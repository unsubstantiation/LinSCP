# Incomplete features after PR #190

Baseline: `3ac82830fee14c5bd98f5d1b8abdbb951832f20c`.
Branch: `arena/e494ff0b-sshboss`. Date: 2026-12-02.

This bounded source audit supersedes scheduling in the
[ac42a98 audit](incomplete-feature-audit-ac42a98.md), not its historical results.
Missing implementation, deliberate safety restrictions, optional scope and
runtime evidence are different categories. This is not exhaustive certification.

## Already landed and accepted

PR #190 implemented localized queue retry-blocker explanations. PR #189 added
stable API blocker codes, expanded recovery process-death/backfill/unsafe-target
fixtures, exact/nonempty recovery gates and the diagnosed GTK unnamed-text
selector correction. Do not reschedule these as absent features.

[Baseline ac42a98 runtime evidence](runtime-acceptance-ac42a98.md) records passing
Linux/Windows recovery gates and Rust suites, packaged GTK restore/rekey,
Windows native checks, Android same-signed-artifact user-image checks and the
final Debian package/upgrade workflow. These are actual results, not static
fixture counts. They do not certify the newer 3ac8283 frontend or power loss.
The signed APK envelope, material ownership journals, resume/move safety
contracts, Keystore, FTPS mapping and proxy-secret preservation already exist.

## Ordered development chunks

Chunk one is a small confirmed UI correctness gap. P1 external acceptance can
proceed in parallel. Larger capabilities need the safety contract and product
scope agreed before removing refusals.

| Chunk | Kind / priority | Incomplete work and completion criterion |
| --- | --- | --- |
| **1. Report individual retry refusals** | Implementation / P2 | `retryTask` ignores unsuccessful replies while retry-all reports them. Eligibility can change after rendering. Surface server error or existing localized fallback, refresh stale snapshot, preserve safety/no automatic retry. **Implemented below.** |
| **2. Current-artifact and power-loss acceptance** | Evidence / P1 | Follow existing baseline workflows for 3ac8283, attributing exact commit/job/artifact. Use isolated external fault infrastructure for power loss; process kills do not prove storage durability. No additional mock fixtures as substitute for execution. |
| **3. Reproducible builds** | Build / P2 | No tracked Cargo.lock. Generate reviewed dependency resolution with supported Rust toolchain, decide application lock policy, locked CI and repeated-artifact comparison. Do not invent lock data. |
| **4a. Resume capability extensions** | Capability / P2 | GUI upload, ASCII/directory and verified SAF resume remain refused. Choose one protocol increment under `resume-capability-contract.md`: owned stage/checkpoint, source identity, content verification, conditional publication and cancellation. Internal S3 multipart retry is not GUI resume. |
| **4b. Safe provider/directory moves** | Capability / P2 | Conditional source deletion and unsupported directory/masked/overwrite combinations need exact source/version checks, explicit partial outcomes and destination protection under `safe-move-contract.md`. No generic copy/delete fallback. |
| **5. Interactive conflicts** | Queue/UI / P2 | Ask refuses instead of holding a pending user decision. Add decision identity/state, cancellation, UI/polling and destination revalidation immediately before mutation; preserve overlap and self-copy guards. |
| **6. Optional security/protocol scope** | Product decision | Viewer/tunnel combinations, safe credential handoff, GSSAPI KEX/Android Kerberos and temporary S3-token persistence require approved threat models and lifecycle policies. Refusal must not be bypassed via argv secrets or plaintext storage. |
| **7. External interoperability** | Evidence | Physical SAF/share/lifecycle, production servers/proxies, AD/cross-realm tickets, file-manager integrations, upgrade variants and independent security review need exact environment/artifact records. Emulator/loopback success is not universal acceptance. |

Retired CLI/.NET/PowerShell, recursive SCP streams, extra languages and multi-user
GUI deployment remain scope choices, not automatically approved development.
Conditional S3 marker publication does not make a whole prefix transactional.

## Chunk 2 acceptance update

[Runtime acceptance record](runtime-acceptance-3ac8283.md): Debian and Windows
workflows completed successfully, including recovery/Rust suites and packaged
native checks. Backup and X2Go also passed. Android same-signed-artifact user-image acceptance passed, but the producer
failed on a release-process WebView DevTools socket on userdebug. The entire
Android workflow is not accepted; see the split verdict in the runtime record. These results
validate the 3ac8283 baseline, not this branch's new retry handler. Power-loss
and full new branch-artifact acceptance remain open. This supersedes the
initial all-in-progress snapshot below without claiming whole-Android success.

## Current baseline workflow snapshot

At inspection all five 3ac8283 master runs were in progress: Debian
`47249857105`, Windows `47249857208`, Android `47249857568`, X2Go
`47249857043`, backup `47249857075`. No verdict is inferred. Feature-branch
manual dispatch previously received integration HTTP 403; do not bypass signing,
permission or trigger guards, or merge merely to obtain CI.

## Chunk one implementation

Individual retry now checks the reply and reports unsuccessful/missing results
through the existing error-message/log path using the existing localized
`Cannot retry failed transfers.` fallback. Server detail remains inert text.
The queue refreshes after refusal as well as success, since staging/lifecycle
may have changed since the prior snapshot. No endpoint, retry predicate, automatic
retry, success toast or new transfer capability is introduced. Transport failure
handling remains in the existing API helper; no speculative transport retry was
added. Original transfer and cleanup errors remain separate row data.

Client assertions cover detailed refusal with HTML-like text, missing detail
fallback, exact task ID and queue refresh on refusal and success. An initial test
used the wrong log element ID; corrected to the actual `logOutput`, then the full
UI suite passed. This validates browser behavior, not remote retry execution.

## Validation

- UI `npm test`: passed (typecheck/build, 158 Node tests passed / 1 skipped,
  client regression harness and 182 localization checks).
- Python suite: 347 tests passed (12 skipped).
- Parity/report, hygiene, shared frontend routes, CI execution inventory
  (767 Rust attributes), translations and whitespace checks passed.
- No ledger promotion: 78/187 verified, 119 granular capabilities / 47 gaps.

Local Cargo/rustc/native tooling is absent; no new Rust or native execution is
claimed.

## Chunk 3 implementation checkpoint

[Reproducible-build policy](reproducible-build-policy.md) defines reviewed lock
adoption, locked CI propagation and independent clean-build comparisons.
Implemented CI capture of real generated Cargo.lock files plus commit/run,
SHA-256 and Cargo/rustc version metadata in both Debian jobs, Windows and the
Android producer, including after later smoke failures. Archived diagnostic
artifacts are separate from unchanged public raw binaries and the signed APK
handoff. No synthetic workspace lock, --locked enforcement or reproducibility
claim is introduced before a toolchain-generated graph can be reviewed.

Validation: 349 Python tests passed (12 skipped); hygiene, CI inventory and
whitespace checks passed. Initial tests correctly rejected extra artifact
uploads; adjusted their accounting to distinguish and verify diagnostic ZIPs
while retaining public raw-file and APK-envelope assertions. Recorder unit tests
use fixture bytes, not fabricated dependency resolution. Actual CI capture,
lock adoption and repeated native-build comparison remain unexecuted here.

## Chunk 4 implementation checkpoint (both tracks)

See [resume/move foundations](chunk-4-implementation.md). Internal S3 multipart
completion now requires the exact contiguous part set verified during this
attempt, preventing extra checkpoint entries from entering completion XML.
SAF has a default-refusing version-conditional deletion interface, without
stat/delete fallback or route enablement. Both contracts still require larger
ownership/publication/outcome implementations before unsupported operations can
be enabled. Rust fixtures extended; 349 Python tests passed (12 skipped).
No new GUI resume or provider move support is claimed.
