# Contributing to State-Loop

Thank you for your interest in contributing to State-Loop!

## Before You Start

1. Read [`docs/work-orders/README.md`](docs/work-orders/README.md) for module boundaries, file ownership, environment setup, and shared security/code rules.
2. Browse open [Issues](https://github.com/Lin830326/state-loop/issues) — look for `good first issue` and `help wanted` labels.
3. For security vulnerabilities, **do not** open a public issue; follow [`SECURITY.md`](SECURITY.md) to report privately.

## Local Setup & Verification

Run the full test suite before opening a pull request:

```sh
python engine/check.py
```

On Linux and macOS, use `python3` if needed. Paste the final summary line from `check.py` into the **Proof** section of your PR.

## Pull Request Guidelines

- **Focused scope:** Keep PRs small and scoped to one module/issue.
- **Zero runtime dependencies:** The engine (`boa_engine` only), SDKs, approval web UI, and HTTP entry keep zero extra third-party runtime dependencies so air-gapped environments can install offline.
- **Tests first:** Add regression or conformance tests that fail before your fix and pass after.
- **English-only public repo:** Keep code, comments, tests, and documentation in clear English.
- **License:** By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
