# Incomplete features after PR #189

Baseline: `ac42a989bd73f6bdca932927817579c5e70fd692` (master).
Branch: `arena/f68ba7f1-linscp`. Audit date: 2026-12-02.

This bounded source audit supersedes the scheduling in the
[7c3d800 audit](incomplete-feature-audit-7c3d800.md). It distinguishes missing
implementation, deliberate safety restrictions, optional product decisions and
runtime evidence. It is not an exhaustive security or parity certification.

## What is already implemented

PR #189 landed stable retry-blocker codes, 30 service SSH/TLS publication
process-death cases, eight existing-key sidecar-backfill cases, four sequential
engine staging/recovery deaths and unsafe-target refusal assertions. The
packaged GTK timeout was diagnosed through baseline check annotations: the
revealed location widget was an unnamed focused editable text node. Recognition
of that shape, strict chooser scoping/readback, bounded redacted diagnostics and
four exact/nonempty Linux/Windows recovery CI gates are implemented. Do not keep
adding static fixtures in place of actually running those gates.

Earlier work already implemented transaction journals, owned-material cleanup,
upload-resume refusal wording, resume/move safety contracts and the separate
archived signed-APK/digest handoff. Android user-image acceptance passed on
7c3d800; that does not certify this new baseline. Keystore, Windows registration,
FTPS mapping, proxy-secret preservation and stale-pane request handling are not
newly missing features.

## Development chunks

The first chunk is the smallest confirmed user-visible implementation gap.
P1 runtime acceptance should proceed in parallel on authorized infrastructure.
Do not remove fail-closed guards without implementing the relevant invariants.

| Chunk | Priority / type | Remaining work and completion criterion |
| --- | --- | --- |
| **1. Explain blocked retries in the queue UI** | P2 implementation | API codes now exist, but the UI hides Retry without explaining why. Render localized, escaped cleanup/staging explanations and generic unknown-code fallback, retaining original errors and compatibility with older snapshots. **Implemented in this branch; validation below.** |
| **2. Execute recovery and packaged native acceptance** | P1 evidence / targeted fixes | Run existing Linux/Windows recovery gates and native GTK restore/rekey. Inspect failures before more source changes. Run the new baseline's exact signed APK on a user image. Test power loss separately from process termination. Native Linux GTK correction and Rust fixtures are not accepted solely by Python tests. |
| **3. Reproducible builds and lock policy** | P2 build | No tracked Cargo.lock. Generate/review dependency resolution with the supported toolchain, decide application lock policy, apply locked CI where appropriate and compare repeated artifacts. Never hand-invent lock resolution. |
| **4a. Conditional upload/SAF resume** | P2 capability | GUI uploads, ASCII/directory and verified SAF resume remain refused. Select one bounded protocol/provider increment under `resume-capability-contract.md`: owned checkpoint/stage, source identity, content verification, conditional publication and cancellation. Internal multipart retry is not GUI resume. |
| **4b. Safe provider/directory moves** | P2 capability | Conditional source deletion and supported directory/masked/overwrite combinations remain limited. Follow `safe-move-contract.md`; exact source/version verification, explicit partial/unknown outcomes and destination protection must precede expansion. No generic copy/delete workaround. |
| **5. Interactive queue conflicts** | P2 queue/UI | Ask refuses rather than suspending a task for a user decision. Add decision identity/state, cancellation, polling/UI and destination revalidation immediately before mutation; retain overlap/self-copy guards. |
| **6. Optional protocol/security extensions** | Product/security approval | Viewer/tunnel combinations and credential handoff, GSSAPI KEX/Android Kerberos and saved temporary S3-token persistence need explicit scope and threat-model decisions. Existing refusal is not a license to pass passwords through argv or persist temporary secrets. |
| **7. External acceptance** | Evidence | Physical Android SAF/share/lifecycle, file managers, production servers/proxies, AD/cross-realm tickets, Debian upgrades and independent security review require exact artifact/environment/result records. Mocks and local loopback cannot certify these. |

Optional retired CLI/.NET/PowerShell, recursive SCP directory streams, extra
languages and multi-user GUI deployments remain scope decisions, not approved
implementation commitments. Conditional S3 marker publication is not a
prefix-wide transaction. The parity ledger's mixed evidence/capability gaps
must not be interpreted as a count of wholly absent features.

## Chunk 2 runtime update

[Exact runtime acceptance record](runtime-acceptance-ac42a98.md): Linux/Windows
focused recovery gates and Rust suites passed. Packaged Linux GTK restore/rekey
now passed, accepting the observed unnamed-text chooser correction through the
native lifecycle step. Windows native checks and its workflow completed
successfully. Android producer and same-artifact user-build-image acceptance
passed, with matching APK SHA-256 recorded in user-image check annotations.
These are ac42a98 results, not a full build of this branch's new frontend.
The Debian package workflow was still running after native lifecycle success.
Power-loss and new branch-artifact acceptance remain open. This supersedes the
initial snapshot below; no broad parity/security verification is inferred.

## Baseline CI snapshot

At inspection these master workflows were in progress, not branch validation:
Debian `47154913845`, Windows `47154913587`, Android `47154914049`, backup
`47154913633`, X2Go `47154913640`. Debian job metadata showed both package and
Linux-check jobs unfinished. No verdict is inferred. Previous integration
permissions denied manual feature-branch dispatch; do not merge just to get CI
or bypass trigger/signing guards.

## Chunk one: implementation and boundaries

`source/gui/web/index.html` now shows visible retry help for Failed/Cancelled
tasks only when the authoritative `retryable` field is explicitly false:

- `cleanup_started`: staging cleanup has started; start a new transfer.
- `staging_unavailable`: staged upload data is unavailable; start a new transfer.
- Missing, unknown or otherwise inapplicable code: generic unavailable message.

Messages are localized in English, German, Spanish and French through the
existing catalogs and generated artifacts. Codes are never reflected as user
prose or markup; all rendered messages are escaped. Original transfer/cleanup
errors retain their separate presentation. This does not alter status, retry
endpoints, eligibility or transfer safety, and gives no guarantee a new transfer
will succeed. Older snapshots without `retryable` retain the existing Retry
button. A blocker code cannot suppress an explicitly eligible task. Active and
completed tasks do not gain noisy unavailable notices. Help is visible text,
not a tooltip-only explanation or repeatedly announced alert.

Client regression assertions cover cleanup/staging explanations, preserved
errors, unknown HTML-like codes, missing codes, eligible tasks, legacy snapshots
and running lifecycle suppression. An older assertion checked that the entire
cancelled row did not contain the word Retry; it now checks button absence,
because the row intentionally explains why retry is unavailable.

## Validation

- `npm test` in `ui`: passed (TypeScript check/build, 159 Node tests with
  158 passed / 1 skipped, client regression harness, 182 localization checks).
- Python suite: 347 tests, OK (12 skipped).
- Parity/report, repository hygiene, shared frontend route consistency, CI
  execution inventory (767 Rust attributes), generated translations and
  whitespace checks passed. Ledger remains 78/187 verified, with 119 granular
  capabilities / 47 capability gaps; no evidence promotion.
- The initial UI run exposed the obsolete whole-row Retry assertion described
  above; after updating it to test button absence, the full UI run passed.

No Cargo/rustc is available locally. Browser harnesses do not execute native
GTK, Rust transfer code or Android acceptance.
