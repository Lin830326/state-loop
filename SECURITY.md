# Security Policy

## Supported Versions

| Version | Supported | Runtime Requirement |
| :--- | :---: | :--- |
| `0.10.x` | Yes | Node.js `^22.13.0` or `>= 23.4.0` |
| `< 0.10.0` | No | Upgrade to `0.10.x` |

## Security Model & Scope

State-Loop is a **100% user-space Node.js application-layer execution and transaction guard**. It is designed to complement — not replace — OS-level or container-level isolation (such as Docker, gVisor, or Firecracker).

### In-Scope Security Boundaries
- **Draft-First Transactional Integrity (`StateKernel`)**: Mutations stage into isolated JSON drafts and cannot bypass deterministic validators, RBAC, approval gates, or monotonic fencing tokens.
- **User-Space Transform Isolation (`ZeroCapabilityRuntime`)**: Generated pure state transforms run inside Node.js `Worker --permission` (zero `fs`/`child`/`worker` capabilities) + locked `vm.createContext` (`codeGeneration: { strings: false, wasm: false }`) with timeout, heap, output-byte, and non-deterministic API (`Date`, `Math.random`) enforcement. Each worker lives in its own child process, so running out of memory ends that process and not the host. Where child processes are not allowed the worker stays in the host process and this last protection is missing; `probeSandboxCoexistence` reports it.
- **Dual-Sandbox Coexistence (`probeSandboxCoexistence`)**: Defaults strictly to `fail_closed` (`RUNTIME_OUTER_SANDBOX_CONFLICT`) if an outer host sandbox blocks Worker creation. The `vm_isolated_fallback` mode is strictly opt-in for environments that already enforce outer OS/container isolation.
- **Dual-Domain Taint Isolation (`dual-llm.ts`, `ssi-runtime.ts`)**: Masks `untrusted` fields into an opaque vault and restricts declassification through deterministic schema allowlists (`enum`, `int_range`, `regex_bounded`) plus secret-literal leak scanning.
- **Supply-Chain CLI Attestation (`external-bridge.ts`)**: External tool bridges execute with `shell: false`, JSON over `stdin`, strict output/timeout limits, executable allowlists, and pre-execution SHA-256 verification (`BRIDGE_DIGEST_MISMATCH`).
- **Approved Rules (`state-loop mcp`)**: The MCP server loads rules only from the append-only approval record in `.state-loop/kernel.sqlite`. Files that differ are reported, not used, and a missing, older or altered record is refused. Loosening a rule needs a signed human token or a person at a terminal (`state-loop rules approve`).
- **Cryptographic Separation of Duties (`capability.ts`)**: Ed25519 principal tokens prevent agents from self-signing human or verifier gates and support millisecond key revocation.

### Out of Scope
- OS kernel / V8 engine / Node.js runtime CVEs (please report upstream to the Node.js Security Team).
- Compromised host environment where an attacker already has unrestricted filesystem or root access to modify the SQLite database or host process directly.
- Misconfigured business rules where an operator explicitly disables validation or grants unrestricted admin/approver permissions to untrusted actors.

## Reporting a Vulnerability

We welcome responsible disclosure, red-team findings, and sandbox escape reports!

1. **Please do NOT open a public GitHub issue** for an unpatched security vulnerability.
2. Use **GitHub Private Vulnerability Reporting (Security Advisories)** on the repository, or contact the maintainer privately with:
   - Affected module / file path and version (`node -v`, OS)
   - Minimal reproducible proof-of-concept (PoC) script
   - Impact assessment (e.g., sandbox escape, taint bypass, gate bypass, SHA-256 bypass)
3. We aim to acknowledge reports within **72 hours** and provide a fix or mitigation plan promptly once reproduced.
