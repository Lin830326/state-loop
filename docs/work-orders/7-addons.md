# 7. Add-on Modules

**Summary:** Optional capabilities not needed by every organization, packaged separately so omitting them leaves engine behavior completely unchanged.

[Shared rules and setup](README.md) · Lives in `engine/addons/`, one directory per add-on

## Shared Rules

- **Installed separately:** Never bundled into the engine or SDK packages, and never required by them.
- **Public operations only:** Talk to the engine through documented operations and CLI commands—never read or write ledger tables directly. Open an issue for module 6 if something is missing.
- **Security stays in the engine:** Add-ons can never weaken access rules; omitting or running an older add-on never lowers security.
- **Version check first:** Verify the engine version on startup and exit with a clear message on mismatch.
- Removing an add-on leaves the engine and ledger working normally.

## 7-A Lesson Exchange (Originally 6-4)

**Done (2026-12-27).** See [README](../../engine/addons/lessons/README.md) and [SPEC](../../engine/addons/lessons/SPEC.md).

Share lessons learned in one department or subsidiary with another after human review. Design rationale: [Proposal 6-4](../../engine/designs/6-4-lesson-exchange.md).

**Zero engine changes.** Although the proposal suggested a new `lesson.import` op and schema columns, existing operations achieve the same guarantees:

| Step | Mechanism |
|---|---|
| Export | Call `lesson.list` as an **agent** for `active` lessons. The engine replaces untrusted text with a redaction marker; any lesson containing that marker is excluded from export |
| Pre-export review | Keep only `kind`, `checks`, `paths`, and `text`; a source owner reviews each lesson |
| Import | Stays in a file—**never written to the ledger** until confirmed, so agents cannot see it |
| Confirm | Shown to a human one by one; on approval, recorded via `lesson.record` as that **human** |

Trade-offs:

- Imported lessons become `note` entries without `self_heal` `paths` or `hits`; relevant paths are written into `text`.
- The engine does not validate check names in `checks`, so the add-on checks against the target config and skips/lists unknown checks.
- The engine does not track provenance; the add-on keeps its own record (file, SHA-256, who confirmed which entries and when) to skip duplicates on re-import.

Where this summary differs from the add-on spec, the spec is authoritative.

**Out of scope:** Reusable code actions (must be re-proved under the target rules).

## 7-B Ledger Retention and Cleanup (Originally 6-5)

Archive old records into a separate file to keep the active ledger compact while preserving tamper evidence. Design: [Proposal 6-5](../../engine/designs/6-5-retention-and-deletion.md).

**Split across two layers:**

| Location | Responsibility |
|---|---|
| Engine (Module 6) | New ledger schema; recognize "sealed" marker and refuse writes; retain archived change IDs and last fence numbers |
| Add-on | Rotation workflow, archive files, hash manifests, scheduled destruction |

The engine portion must ship with the engine so older binaries cannot keep writing to a sealed ledger and lose changes.

Because rotation moves tables directly, it is the sole exception to the public-operations-only rule; build it from the same engine source at the exact same version.

## 7-C Corporate Login Connector (Optional)

Connect the [approval web UI](1-approval-web.md) and [HTTP entry](2-http.md) to corporate identity providers via OpenID Connect (OIDC).

**Confirm demand first.** Not needed if your host application already authenticates users—see Module 2's [Human login](2-http.md#human-login-optional).

- Implements Module 2's `identify` and `handle` functions.
- Maps IdP groups to `roles`.
- Verifies token signature, issuer, audience, expiration, and `nonce`. Signing algorithms come from local config, never from the token header.
- `login`'s `next` parameter accepts same-origin paths only to prevent open redirects.

## Acceptance Criteria

- [ ] With no add-ons installed, all existing tests pass and behavior is unchanged.
- [ ] Every add-on installs and uninstalls cleanly without affecting the engine or ledger.
- [ ] Mismatched engine versions fail fast with clear instructions.
- [x] 7-A: Before confirmation, agents see nothing in `state.context` or `lesson.list`; export files contain zero untrusted raw text.
- [ ] 7-B: All acceptance tests in Section 6 of the proposal pass.
- [ ] 7-C: Expired, mis-signed, and wrong-audience tokens all fail.
