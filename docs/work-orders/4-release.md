# 4. Testing and Release

**Summary:** Make testing effortless and produce trustworthy release packages for end users.

Testing and packaging are done. Code signing and publishing are pending.

[Shared rules and setup](README.md) · Lives in `.github/workflows/` and build/packaging scripts in `engine/`

## Read First

- Engine README: [Building](../../engine/README.md#building), [Before sharing with others](../../engine/README.md#before-sharing-with-others), and [Testing](../../engine/README.md#testing)
- [`release.py`](../../engine/release.py), [`pack.py`](../../engine/sdk/pack.py), [`licenses.py`](../../engine/licenses.py), [`build.rs`](../../engine/build.rs)
- Public repo [`ci.yml`](https://github.com/Lin830326/state-loop/blob/main/.github/workflows/ci.yml) (legacy TypeScript suite, for workflow reference)

## Tasks

Execute in order.

### 4-1 Testing (Done)

| Where | Command | When to use |
|---|---|---|
| Local machine | `python engine/check.py` | Before every PR. Tests your local OS at zero cost |
| GitHub Actions | Actions -> Engine -> Run workflow (can select one runner) | Before release, or to test an OS you do not have locally |

Both run the same script [`check.py`](../../engine/check.py). Locally it tests a standard build; on GitHub it tests the portable release build from [`release.py`](../../engine/release.py). It runs unit tests, conformance tests, SDK tests, approval web UI tests, HTTP entry tests, and checks version parity across all four manifests.

- **Private repo runners are billed.** Selecting `all` costs ~$1.50 and takes ~30 minutes (over half on Intel macOS); Linux alone is under $0.10, Windows ~$0.20.
- Add new module tests as one line in `tests()` in `check.py`.
- Optional suites (A-Lang when `alang`+`z3` exist, browser tests when Chrome/Edge exist, .NET when .NET 10 SDK exists) are skipped cleanly when tools are missing and noted on the final summary line.
- GitHub pins Rust 1.101.0, pins every Action to a commit SHA, and grants `contents: read` only. Future automated publishing must live in a separate job with scoped write permissions.

### 4-2 Five Platforms (Done)

Windows x64, Linux x64 and arm64, Apple Silicon macOS, and Intel macOS all build and pass tests on GitHub. A-Lang runs on Linux; browser tests skip ARM Linux. Engine bugs go to module 6.

### 4-3 Packaging (Done)

Trigger the GitHub workflow with `all`. After all five targets pass, it builds packages, installs them on every target, and runs the demos. Download the `packages` artifact containing:

| Files | Registry |
|---|---|
| `state-loop-client-....tgz`, `state-loop-lessons-....tgz` | npm |
| Five `state_loop_client-....whl` wheels | PyPI |
| `StateLoop.Client.....nupkg` | NuGet |
| `SHA256SUMS` | Download verification |

- The exact binaries that passed testing are packaged (never rebuilt).
- `pack.py` bundles the approval web UI, HTTP entry, and key tool into the Node.js package; `accept_sdk.py` verifies the exact file manifest.
- To bump SQLite, update the URL and hash at the top of `release.py`.
- **Whenever bumping Rust or changing `Cargo.lock`, regenerate the license inventory** on Windows GNU: run `cargo fetch`, then `licenses.py`. Packaging blocks unlisted crates, though it cannot detect stale standard-library metadata.

**Nice to have:** Create a draft GitHub Release automatically on tag push for manual publishing by the maintainer.

### 4-4 Speeding Up the Linux musl Build

The musl build takes 43 ms on a 50 KB payload vs 23 ms on glibc because musl repeatedly returns and re-requests memory from the OS. Testing with a simpler allocator matched glibc on small writes and recovered most of the 50 KB gap.

Switch to [mimalloc](https://github.com/microsoft/mimalloc) (MIT). Pin a version, download and hash-verify it like SQLite (do not vendor source in git), and place the linker wrapper in `engine/build/`:

- Link mimalloc **before** musl's `libc.a` to avoid duplicate-symbol errors. Because Rust `link-arg` appends at the end, use a linker wrapper script.
- Name the wrapper like `gcc` or `cc` (names containing `ld` cause Rust to pass different flags).
- Confirm the sandbox's 64 MB memory limit (`src/sandbox/worker.rs`) still holds after swapping allocators.
- Add mimalloc to `licenses.py` since it is not in `Cargo.lock`.

### 4-5 Code Signing

Unsigned binaries can be quarantined by antivirus software (observed in early prototypes). Requires a Windows code-signing certificate and an Apple Developer account (with notarization). **Certificates are acquired by the maintainer and never committed.**

### 4-6 Publishing

Artifacts are ready; publishing is pending. Checked on 2026-12-30: `state-loop-client` and `state-loop-lessons` are available on npm and PyPI; `StateLoop.Client` checked on NuGet on 2026-12-27. **Accounts and final publishing are handled by the maintainer.**

- **npm:** Single package (~25 MB) bundling all five platforms so air-gapped machines do not have to pick platform sub-packages.
- **PyPI:** One wheel per platform; `pip` selects automatically.
- npm rejects packages missing any of the five platforms or built with `--internal`. Source `package.json` keeps `"private": true` and strips it only during packaging.

**Release day checklist (in order):**

1. Merge into the public repo, reconciling root `README.md`, `CHANGELOG.md`, `SECURITY.md`, and `NOTICE`. Decide whether the legacy npm package should exclude the new `specs/` files.
2. Search for `Not yet published` / `Not published yet` and remove those notices.
3. Enable GitHub Private Vulnerability Reporting (linked from `SECURITY.md`).
4. Run the workflow with `all` on the release commit, download `packages`, and verify with `sha256sum -c SHA256SUMS`.
5. Test-upload to TestPyPI and verify `pip install --index-url https://test.pypi.org/simple/ state-loop-client`.
6. Publish to npm, PyPI, and NuGet (`npm publish <file>`, `twine upload *.whl`, `dotnet nuget push <file>`). Versions are immutable once published.
7. Create the GitHub Release and attach all files from `packages`.
8. On a clean machine, follow [installation instructions](../../engine/sdk/README.md#installation) for each package and run the demos.

Add Maven once module 3 completes Java.

**Out of scope:** Auto-updates, Homebrew/winget formulas, Docker images.

## Pitfalls

- GitHub Windows runners default to MSVC; pin `x86_64-pc-windows-gnu` and link with Rust's bundled MinGW-w64 so versions match the license inventory.
- Package versions live in four files (`Cargo.toml`, `pyproject.toml`, `package.json`, `StateLoop.Client.csproj`); fail immediately on mismatch.
- Never attempt to evade antivirus false positives; log the vendor and detection name for the maintainer.
- Investigate flaky tests rather than retrying or inflating timeouts.

## Acceptance Criteria

- [x] One command runs all tests; verified to fail when a deliberate bug is introduced.
- [x] All five platforms pass on GitHub Actions (including Apple Silicon and Intel macOS); re-run on the release commit before publishing.
- [x] Single run produces all packages, installs on all five platforms, and runs demos. Linux x64 additionally tested on minimal AlmaLinux 9, Alpine, and Debian containers.
- [x] Zero build-machine paths found in release binaries.
- [ ] Before/after allocator benchmarks on the same machine, README numbers updated, and all four conformance suites pass.
- [ ] After signing: Windows and macOS downloads open cleanly without unknown-publisher warnings.
