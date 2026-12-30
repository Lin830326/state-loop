# 3. .NET and Java SDKs

**Summary:** Make connecting .NET and Java systems to the engine as simple as Python and Node.js.

**.NET is done**—see its [README](../../engine/sdk/dotnet/README.md) (macOS tested on GitHub Actions only). Java has not started. The owner of this module also maintains the Python, Node.js, and .NET SDKs.

[Shared rules and setup](README.md) · Lives in `engine/sdk/dotnet/` and `engine/sdk/java/`

## Read First

- [Python SDK README](../../engine/sdk/python/README.md): reference for features and API ergonomics
- [`client.py`](../../engine/sdk/python/src/state_loop_client/client.py) and [`worker.py`](../../engine/sdk/python/src/state_loop_client/worker.py): ~220 lines each—the clearest specification
- [`test_client.py`](../../engine/sdk/python/tests/test_client.py): 26 tests that every new language SDK must match
- Spec Sections 1 & 3

## Scope

| Area | Details |
|---|---|
| Connection | Spawn engine, send requests, read replies, timeouts, restart and retry on crash |
| Identities | `agent`, `human`, `service`, each with `call`, `list` (auto-paginating), `watch` |
| Errors | Throw typed exceptions on engine rejection with `code`, `message`, `retry`, `details` |
| Worker | External system integration: user provides only read/write/reconcile callbacks and checks |
| Demo | Prints the exact same five lines as the Python demo |

**Out of scope:** `init` (AI agent setup) and the A-Lang checker. Both are language-agnostic and already provided.

**Targets:** .NET 10+ and Java 17+. Confirm actual demand before supporting older runtimes such as .NET Framework.

**Packaging:** NuGet for .NET, Maven for Java. Bundle all platform engine binaries into one package so users never pick a platform manually, using the same binary lookup order as Python. Provide a packaging script in the SDK directory for module 4's release pipeline.

**JSON:** Use built-in `System.Text.Json` for .NET. Java has no built-in JSON library; consider a small zero-dependency implementation to avoid Jackson version conflicts in host apps.

## Pitfalls

Follow the existing SDKs and their inline comments. Items marked `(*)` are not covered or tested in existing SDKs and must be implemented and tested in new languages.

- Multiple threads share one engine process. Replies arrive in FIFO order—**match by order, not by `id`**, because malformed requests return `id: null`.
- After a request times out, its late reply may still arrive; never hand it to the next caller.
- If the engine dies mid-call, restart it and resend the exact same line **with the same `id`** so execution stays idempotent.
- `(*)` Always drain `stderr` so the pipe buffer never stalls the engine; retain the last few lines for diagnostics.
- Always use UTF-8, never the OS default encoding.
- On Windows, never search the current working directory for the engine binary.
- `(*)` Ignore `Ctrl-C` in the child engine process so the host can finish shutting down cleanly. Where the language lacks this, verify that restarting the engine resumes in-flight changes and document it.
- `(*)` Never route money through `double`. Use `decimal` in .NET and `BigDecimal` in Java, preserving precision when serializing/deserializing JSON numbers. The engine preserves formatting (`1.10` stays `1.10`) but rejects numbers that exceed IEEE-754 double precision (e.g. `12345678901234.567`), in which case users should use strings.
- Reject `NaN` and `Infinity` before sending with a native exception (like Python's `ValueError`). Handle lone UTF-16 surrogates per `test_client.py`—many JSON libraries silently replace them.
- Preserve object key order (`LinkedHashMap`, not `HashMap`, in Java).
- In workers, treat unknown errors during write as `unknown` outcome, never `not_done`.

## Acceptance Criteria

- [ ] All 26 tests from `test_client.py` have equivalents. Skip concepts the runtime lacks (e.g. `fork`) with an explanation.
- [ ] Demo output matches the Python demo verbatim and is wired into [`accept_sdk.py`](../../engine/conformance/accept_sdk.py).
- [ ] Passes on Windows and Linux; verified on macOS via GitHub Actions.
- [ ] Installs offline and brings in zero third-party runtime dependencies.
- [ ] Someone unfamiliar with the project can integrate a mock ERP using only the README.
