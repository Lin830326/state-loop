# Changelog

Changes to the engine. Newest first, one item per line.

## Unreleased

- A-Lang rules can now be stored in the ledger: submit them with `state-loop-client alang apply`. Loosening changes explain what will now be accepted and require human approval; tightening changes take effect immediately; editing files on disk has no effect. Requires `alang` 2.6.0. File-based checking remains unchanged.
- All five target platforms (Windows x64, Linux x64 and arm64, Apple Silicon and Intel macOS) now build and pass tests on GitHub Actions. Selecting `all` also builds release packages, installs them on each platform, and runs the demos.
- When the HTTP entry rejects a request, it drains any remaining request body before closing the connection. Previously, clients that finish sending before reading (such as Python's `urllib`) could see a dropped connection instead of the authentication error.
- Added [engine documentation](engine/README.md) and a [security policy](SECURITY.md) covering vulnerability reporting and known limitations.
- Release artifacts are now ready for npm and PyPI: a single Node.js package bundles engines for Windows (x64), Linux (x64, arm64), and macOS (Apple Silicon, Intel); Python wheel filenames use PyPI-compatible platform tags. Packaging no longer requires specifying a platform manually; binaries that only run on some machines or embed build-machine paths are rejected unless `--internal` is passed.
- `state-loop-client` gained `export` (audit log export). The Node.js package no longer ships a `state-loop-engine` binary; use `npx state-loop-client ...` for engine utilities.
- Added `engine/release.py`: build a portable engine binary in one command, with SQLite compiled in (verified by hash after download), musl on Linux, and no build-machine paths in the binary.
- The Node.js package now bundles the approval web UI, HTTP entry, and key management tools. Run `npx state-loop-client web`, `http`, and `keys` directly without fetching the source tree.
- Replaced `NOTICE` with one specific to this engine (the previous one referenced the older TypeScript codebase).
- `init` now reports whether it is using rules from the ledger or the config file, and prints copy-pasteable commands regardless of directory name. When Codex uses a different config format, `init` leaves it untouched and prints the two lines to add manually while completing everything else. Stops if a ledger exists without a config file.
- A-Lang checker: default values do not count on deletion, so deletes are rejected unless `allowDelete` is set. Lookup for `alang` no longer searches the current working directory.
- Workers in all three SDKs truncate overly long rejection reasons, check messages, and receipts before sending. Previously the engine rejected them, causing infinite retries and hiding the reason from the agent.
- Fixed the approval web UI: clicking "Refresh" reloads the currently open change and warns if it was modified. Very long field names with many diffs no longer exhaust memory. Right-to-left text and invisible characters are now clearly marked.
- HTTP entry `--origin` now actually works for browser requests from that origin: CORS preflight requests are answered properly.
- HTTP entry now queues per identity with individual limits so one busy agent cannot starve others (returns 429 when full). Queued requests are dropped on disconnect, key revocation, or shutdown. If the engine does not respond within 30 seconds, it is replaced with a fresh process so subsequent requests do not stall.
- MCP now caps batches at 100 messages per line and stops processing remaining messages when combined replies grow too large.
- Approval tools, dialogs, and notifications quote user-supplied descriptions, reasons, and check messages, wrap and mark long lines, and highlight right-to-left text and invisible characters.
- Automatically recorded lessons only reference field names that a human has seen; older lessons from before the upgrade are left unchanged and can be archived by a human. Reusable code shown to agents strips comments and very long string literals.
- Untrusted content remains hidden from agents even after changing shape. References that expand past the size limit are rejected. On first startup after upgrading, the engine re-scans for content that should be hidden.
- Anyone who edited a change cannot approve it, not just the last editor. AI agents cannot log costs or ask questions against another agent's change.
- Undo follows the policy currently governing the entity. Pending undo requests are voided if the policy changes to disallow that undo.
- **Upgrade `alang` to 2.5.0 before using A-Lang rule checks:** the Node.js package now uses its new `eval` and `inspect` commands and rejects older versions on startup. List-item checking dropped from ~3 ms to 0.1 ms per item.
- **Rule change workflow updated:** active rules are stored in the ledger. Editing the config file requires running `state-loop-engine rules apply`; restarting alone has no effect. By default, loosening requires human approval while tightening takes effect immediately; organizations can also choose `all` or `direct` via `ruleChanges`. Once applied, running engines pick up changes without restarting. Use `rules` to inspect active rules and history, and `rules recover` if no approvers remain available.
- **Upgrade note:** the ledger upgrades to schema version 3, which older engines cannot open. The config file at upgrade time becomes version 1, so review it before upgrading.
- **New projects created by `init` require local terminal approval for loosening rules:** `ruleChanges` no longer sets `tenant`, preventing command-executing AI agents from posing as approvers (at the cost of no notifications). Existing projects are unaffected; to switch, remove `tenant` and run `rules apply` (that change itself requires approval).
- AI agents are informed how rule changes work: tool descriptions mention submitting via `rules apply`, and after submission they note that agent tools cannot inspect that change. Approval tools no longer suggest alternate approval paths when rejecting non-human callers.
- Fixed HTTP entry and approval web UI idle timeout: increased from 5 seconds to 3 minutes so a reverse proxy closes idle connections first instead of cutting off newly arrived requests.
- Fixed Python SDK: if the engine crashes mid-response, subsequent calls no longer time out; the SDK restarts the engine and retries. Truncated notifications now raise `EngineError`.
- Added .NET SDK (`engine/sdk/dotnet/`): propose, approve, watch notifications, and integrate external systems with parity to the Python SDK, plus demos and NuGet packaging. Windows and Linux engines are bundled in one package. Does not include `init` or the A-Lang checker.
- Fixed double-clicking "Approve" in the approval web UI accidentally approving the next unseen change.
- Added a "Lessons" tab to the approval web UI to approve agent-recorded lessons or archive unused ones, highlighting lessons beyond the 20-item limit visible to agents at startup.
- Added HTTP entry (`engine/http/`) and key management (`engine/auth/`): remote systems use `/v1/call` and `/v1/watch`, AI agents use `/mcp`, and organizations plug in their own human login. Node.js SDK gained `forward` to proxy requests verbatim.
- Work orders: corporate login, lesson exchange, and ledger cleanup moved to optional add-on modules.
- Added the "Lesson Exchange" add-on (`engine/addons/lessons/`): export lessons to a file, adopt them elsewhere one by one in the terminal with human confirmation, or withdraw a whole batch. Installed separately with no engine changes.
- Added the approval web UI (`engine/web/`): pending-for-me list, four "before -> after" diff views, approve/return/reject actions, local dev sign-in (compatible with module 2), 375px mobile layout, full keyboard navigation, and real-browser end-to-end tests.
- `change.list` gained the `waitingForMe` filter (`human` only) with schema version 2 index upgrade; added `state.list` (and MCP `state_list` tool), strict read-only `state-loop-engine export` audit export, and design proposals for lesson exchange (6-4) and retention/deletion (6-5).
- `engine/check.py`: builds the engine and runs all tests (including the approval web UI) in one command, and checks version parity across all three SDK manifests. Manual GitHub Actions workflow runs the same checks on Linux, Windows, and macOS.
- Initial version of the engine, specification, conformance suite, and Python and Node.js SDKs.
