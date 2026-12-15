# Security Policy

## Supported Versions

Security fixes are prioritized for the latest minor release on the `main` branch (`Node.js >= 24`).

| Version | Supported |
| ------- | --------- |
| `0.7.x` (`main`) | Yes |
| `< 0.7.0` | No |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for suspected security vulnerabilities.**

Because State-Loop is an AI execution and security kernel (enforcing sandbox isolation, CaMeL dual-LLM taint boundaries, Ed25519 capability verification, SHA-256 bridge attestation, and Z3 policy gates), we treat bypasses in any of these layers as high-priority findings.

To report a vulnerability privately:

1. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab), or
2. Open a minimal encrypted/out-of-band contact request with the maintainer without disclosing exploit details publicly.

Please include:
- Affected file(s), module(s), or CLI/MCP entry point
- Minimal reproduction script or failing `node:test` case
- Expected security invariant vs. observed behavior
- Node.js version and OS (`node -v`, `uname -a` / Windows version)

We aim to acknowledge reports within **72 hours** and coordinate disclosure once a verified fix and regression test are in place.

## Security Boundary Notes

- `ZeroCapabilityRuntime` and `ssi-runtime` execute untrusted transform expressions inside Node.js `>= 24` Worker threads with `--permission` and hardened `vm` contexts. Always keep Node.js patched to the latest `24.x` security release.
- Tier-2 attested CLI bridges (`src/kernel/external-bridge.ts`) enforce `shell: false`, `stdin` JSON transport, executable allowlists, and pre-exec SHA-256 verification. Never pass untrusted user input into `fixedArgs`.
- When deploying `sl-runner` (`src/runner/`), bind to loopback or Unix domain sockets (`UDS`) behind authenticated internal boundaries, and never expose unauthenticated runner ports to the public internet.
