# AGENTS.md

Contributor and coding-agent guide for `Lin830326/state-loop` (`State-Loop Engine v0.1`).

## Repository Map

| Path | Responsibility | Authoritative Reference |
|---|---|---|
| `engine/src/` | Single-binary Rust engine (`state-loop-engine`), SQLite WAL store, Boa JS sandbox, MCP stdio server | [`engine/SPEC.md`](engine/SPEC.md) |
| `engine/sdk/` | Zero-dependency client SDKs (`node/`, `python/`, `dotnet/`) | [`engine/sdk/README.md`](engine/sdk/README.md) |
| `engine/web/` | Browser-based Approval Web UI & lessons review page | [`engine/web/README.md`](engine/web/README.md) |
| `engine/http/` & `engine/auth/` | HTTP gateway (`POST /v1/call`, `POST /mcp`, `GET /v1/watch`) & scoped API keys | [`engine/http/README.md`](engine/http/README.md) |
| `engine/addons/lessons/` | Optional cross-ledger lesson exchange add-on | [`engine/addons/lessons/README.md`](engine/addons/lessons/README.md) |
| `engine/conformance/` | Black-box acceptance suites (`accept*.py`) across engine, MCP, watch, SDK, lessons, and rules | [`engine/check.py`](engine/check.py) |
| `specs/` | A-Lang specs (`change_contract.alang`, `http_entry.alang`, `lesson_exchange.alang`) verified by Z3 | [`specs/change_contract.alang`](specs/change_contract.alang) |
| `docs/work-orders/` | Parallel module roadmap and strict file ownership table | [`docs/work-orders/README.md`](docs/work-orders/README.md) |

> Legacy Node.js `0.10` code is preserved on branch `archive/v0-node`. Do not mix v0 ledgers or config files with Engine `v0.1`.

## Verification Commands

Run the full build and conformance suite before submitting any change:

```sh
python engine/check.py
```

Platform notes:
- **Windows:** Requires the GNU Rust target (`x86_64-pc-windows-gnu`) with MinGW-w64 `dlltool` on `PATH`, Node.js 22+, and Python 3.9+. Set `PYTHONUTF8=1` when invoking individual Python scripts.
- **Targeted A-Lang verification** (when `alang` and `z3` are installed):

```sh
alang check specs/change_contract.alang --z3 --strict
alang check specs/http_entry.alang --z3 --strict
alang check specs/lesson_exchange.alang --z3 --strict
```

- **Targeted module tests:**
  - Rust unit tests: `cargo test --release --locked --manifest-path engine/Cargo.toml`
  - Python SDK: `python -m unittest discover -s engine/sdk/python/tests`
  - Node SDK / Web / HTTP / Auth / Addons: `node --test engine/sdk/node/test/*.test.mjs engine/web/test/*.test.mjs engine/http/test/*.test.mjs engine/auth/test/*.test.mjs engine/addons/lessons/test/*.test.mjs`

## Hard Invariants

1. **Zero third-party runtime dependencies:** The engine (`boa_engine` only), SDKs, web UI, HTTP gateway, and auth module must remain free of extra runtime packages so air-gapped environments work offline. The repository root stays dependency-free.
2. **Spec governs README:** Where `README.md` or module docs differ from [`engine/SPEC.md`](engine/SPEC.md), `SPEC.md` is authoritative. Any unspecified behavior must fail closed.
3. **Host-trusted identity & time:** `actor` and `now` come only from the host, verified Bearer key, or local terminal CLI — never from agent payloads. Requesters/editors cannot approve their own changes by default.
4. **Untrusted text & sandbox safety:** Never render or pass `$untrusted` payloads as trusted instructions; keep stderr logs free of payload values; never trust `after.inline` as executable code.
5. **Module ownership & clean diffs:** Follow file ownership boundaries in [`docs/work-orders/README.md`](docs/work-orders/README.md). Keep PRs focused, tests-first, and strictly English-only with no private URLs, secrets, or local machine paths.
