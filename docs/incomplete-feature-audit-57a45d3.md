# Incomplete features after PR #184

Reviewed baseline: `57a45d386a62131452468ace233008fd6cac2a80` (master).
Date: 2026-12-02. Branch: `arena/2377b03e-sshboss`.

This bounded source audit supersedes the scheduling order, not the historical
records, of [the PR #183 audit](incomplete-feature-audit-6077dff.md).
No Cargo/rustc is available locally. Source presence, a citation mapping and
runtime acceptance are different claims.

## Corrections to the old backlog

- PR #183 implemented chooser diagnostics, Android artifact/image attribution
  and conditional S3 folder-marker publication. Do not reimplement these as
  absent features; provider and native runtime acceptance remain separate.
- PR #184 implemented legacy selective-import cleanup reporting, authenticated
  incremental material reservations, file/directory barriers and restart/fault
  fixtures. Do not describe staged key ownership as wholly unjournaled now.
  Exhaustive service crash boundaries, power-loss behavior and final platform
  acceptance remain open; desktop container transactions must stay intact.
- On this review, five master workflows for **57a45d3** were in progress:
  [Debian 47028540098](https://github.com/unsubstantiation/SSHBoss/actions/runs/47028540098),
  [Windows 47028540084](https://github.com/unsubstantiation/SSHBoss/actions/runs/47028540084),
  [Android 47028540134](https://github.com/unsubstantiation/SSHBoss/actions/runs/47028540134),
  [backup 47028540143](https://github.com/unsubstantiation/SSHBoss/actions/runs/47028540143),
  [X2Go 47028540130](https://github.com/unsubstantiation/SSHBoss/actions/runs/47028540130).
  This is an observation, not a success verdict or validation of this branch.

## Remaining development, broken into reviewable chunks

| Order | Type / priority | Chunk and source boundary | Acceptance |
| --- | --- | --- | --- |
| **1** | P3 tooling; start now | **Reproducible test-evidence inventory.** `check_upstream_parity.py` maps only some Rust files; previous counts were historical. | Deterministic per-file mapped/unmapped counts and platform non-runnable declarations; tests and CI wiring. Never infer execution or promote ledger status. |
| **2** | P1 acceptance + targeted recovery development | **Close selective-import validation.** `restore_journal.rs`, engine/service backup modules and legacy staging in service `lib.rs`. | Compile/run engine/service regressions on Linux/Windows; triage baseline CI; add missing actual service process-kill boundaries before claiming comprehensive crash coverage. Keep shared bytes and fail-closed recovery. Power-loss testing is distinct. |
| **3** | P2 build | **Dependency reproducibility.** No tracked `Cargo.lock`; workspace native dependencies float. | Resolve/review a toolchain-generated lockfile and policy, enforce locked builds where applicable, compare repeat artifacts. Do not fabricate a lockfile. |
| **4a** | P2 design + implementation | **Resume capability contract.** `transfer-resume-safety.md`: GUI upload, ASCII and verified SAF resume refused; FTP/SFTP snapshot pinning unavailable. | Supported protocol/mode matrix first; immutable source checks where possible; explicit best-effort consent otherwise. Do not remove guards merely to advertise support. |
| **4b** | P2 design + implementation | **Safe provider/remote moves.** Service move refusals and `GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED`. | Define copy/verify/delete, cancellation and partial-result semantics; preserve unverified sources. Split provider moves from resume. |
| **5** | P2 product/security | **Interactive conflict workflow.** Queue Ask refuses rather than suspends; multi-source preflight is not wired. | Pending decision IDs, cancellation, polling and destination revalidation before mutation; preserve overlap/self-copy protection. |
| **6a** | P2 optional security expansion | **Viewer combinations.** `ssh-tunnels.md`, service remote desktop handlers: separate-port SPICE tunnel and X11/Waypipe jump forwarding restricted; RDP tickets omit passwords. | Approve supported combinations; viewer-specific secure credential channels, both tunnel lifetimes and cleanup; no secrets in tickets/argv. |
| **6b** | P2 optional security expansion | **Kerberos extensions.** `proto/src/gssapi.rs`: GSSAPI KEX unsupported, Android lacks system runtime; destination settings do not imply jump delegation. | Threat model and protocol design before KEX/delegation; AD/cross-realm/expired-ticket tests for existing implementations. |
| **6c** | P2 product decision | **Saved S3 temporary tokens.** Service save-session refusal; connect-time tokens exist. | Decide whether to persist; only then add encrypted keep/clear, expiry UX and backup policy. |
| **7** | P2 evidence | **External acceptance matrix.** Native desktops/file managers, physical SAF/share/lifecycle, production servers/proxies, Debian upgrades, upstream XML compatibility and independent security review. | Record exact OS/provider/server/artifact/command/result; synthetic or loopback fixtures do not establish general interoperability. |

Chunks 4–6 need explicit product/security choices before expanding capabilities.
The choice to start chunk 1 is bounded scheduling, not a claim that evidence
reporting outranks recovery correctness: runtime chunk 2 can proceed in parallel
on a Rust-capable runner. No workflow guards are relaxed for branch execution.

The parity ledger still distinguishes code gaps, evidence gaps and scope
choices. Retired standalone CLI/.NET/PowerShell, recursive SCP directory
streams, multi-user deployment and extra languages are not newly approved work.

## Chunk 1 implementation

Added `tools/report_test_evidence.py`, with Markdown stdout and `--json` output,
using the existing suite-source map and test-attribute pattern. It lists every
Rust file containing test attributes, its legal citation aliases, unmapped
attribute counts and the ledger's platform-specific `not_runnable` declarations.
Run from any directory; `--root` supports fixture trees. It never changes the
ledger or claims a test ran. These are lexical attributes, including cfg-gated
cases, not executable-case or behavioral coverage measurements.

Fresh source measurement: **761 attributes in 88 files; 229 attributes in 50
unmapped files; 41 platform/suite non-runnable declarations**. These numbers
come from this baseline, not the previous branch's reported 762. Multiple suite
aliases do not double-count a file. A mapped file need not have every case cited;
a declared runnable suite need not have succeeded in current CI.

Two Python fixtures cover alias deduplication, cfg-gated/unmapped counts,
non-runnable reasons, Markdown escaping and empty report rendering. The suite
is explicitly wired into Debian's tooling checks. Use:

```sh
python3 tools/report_test_evidence.py
python3 tools/report_test_evidence.py --json
python3 -m unittest discover -s tools/tests -p test_test_evidence_report.py
```

This first increment exposes the backlog without making new evidence claims.
Future increments can report named-case citations and concrete execution links;
adding suite aliases or upgrading ledger statuses is intentionally not automatic.

Validation on this branch: **332 Python tests, OK (12 skipped)**; parity,
CI test execution inventory, repository hygiene and whitespace checks pass.
Repeated JSON generation is byte-identical. No Rust, GUI, emulator or external
provider tests were run locally, and no feature status was promoted.

## Chunk 4 specification delivered

Separated [resume capabilities](resume-capability-contract.md) and
[safe moves](safe-move-contract.md) into implementation-facing contracts.
They give current route/protocol matrices, proposed extension invariants,
partial/unknown outcome UX, cancellation/retry rules and failure-test matrices.
Current behavior was checked against service transfer enqueue guards,
`remote_transfer_async`, queue resume dispatch and existing safety documents.

The first candidate resume extension is deliberately limited to a separately
reviewed conditional GUI upload path; WebDAV and S3 must not share guessed
range/ownership semantics. The first provider move candidate remains blocked
on conditional deletion of the copied source identity. Neither expansion is
approved/enabled here. Existing best-effort local move metadata races remain
explicit; these documents do not upgrade them to snapshot guarantees.

This completes chunk 4's specification-first deliverable, not resume/move
feature implementation. Follow-up PRs need product choices, backend capability
and result schemas, Rust fixtures and real server/provider acceptance before
removing any refusal. No application or capability-default code changed.

### Chunk 4 refusal regression matrix

Added service fixture
`upload_resume_contract_refuses_all_protocol_families_without_mutation`:
11 scheme spellings/families × copy/move × absent/existing destination (44
requests). FTP rename-risk and best-effort resume approvals plus explicit
overwrite are supplied so they cannot bypass the GUI upload-resume refusal.
Every case requires the specific resume refusal, an empty queue, unchanged local
source bytes and an absent/unchanged remote destination. No capability is enabled.
This checks final observable state, not a remote call transcript or real server.

Static parity/report, hygiene, CI inventory (762 attributes) and whitespace
checks pass. This Rust fixture is uncompiled/unexecuted locally; run
`cargo test -p sshboss-service upload_resume_contract -- --nocapture` on a
Rust-capable runner. Baseline inventory numbers above remain baseline counts,
not the post-fixture count. No runtime or parity status is promoted.

Expanded the existing granted-folder move enqueue refusal fixture across six
remote protocol families and absent/existing destinations (12 requests).
Explicit overwrite, FTP-risk and SAF-publication approvals must not authorize
provider source deletion. Every case asserts the exact provider-move refusal,
an empty queue, retained provider bytes and unchanged destination bytes. The
existing direct-queue bypass refusal fixture is retained. These are source-added
Rust checks, not executed proof; protocol call traces and physical providers
remain acceptance work.

### Baseline CI follow-up (not branch validation)

For master `57a45d3`, Debian run 47028540098's Linux checks/unit job succeeded;
the package job failed in native session editing/backup/restore/rekey. Its
annotations show a file chooser close timeout despite an existing backup path,
including both bounded chooser attempts. Do not infer a missing backup file or
weaken this check without investigating focus/selection behavior.
Windows run 47028540084 failed in the Python harness, not a Rust compiler step:
`test_ci_attribution` POSIX fixtures resolved a WSL bash with no installed distro,
and `/bin/sh` was unavailable. This needs an explicit supported shell/platform
contract; it is independent of resume/move behavior. Backup portability run
47028540143 and X2Go run 47028540130 succeeded. No result above certifies the
new branch fixture, which remains uncompiled locally.

Added `resume_contract_requires_binary_mode_before_queueing_downloads` covering
nine supported download scheme spellings × ASCII/automatic × download/move
(36 requests). Best-effort consent must not bypass binary-mode enforcement;
the saved local prefix and remote source must remain unchanged with an empty
queue. Like the other new Rust fixtures, this is not compiled/executed here.
Together the new/expanded chunk 4 matrices describe 92 refusal requests, not
92 executed test cases or new capabilities. Test attributes now total 763.

### CI attribution harness portability fix

`test_ci_attribution.py` now explicitly gates only its three shell-execution
methods on a POSIX host and `/bin/sh` (plus bash for bash scripts). Their fake
adb/python/sleep executables use POSIX shebang and PATH semantics; Windows'
WSL launcher alone does not provide that environment. The portable workflow
wiring, retry and command-order tests still run on Windows. Debian continues
explicitly running the whole suite, including the three execution methods;
Android release/device checks and production scripts are unchanged. This is
not an xfail of release security checks or a claim that native Windows executes
POSIX fixtures. On Linux all seven attribution tests pass with none skipped;
a Windows runner must confirm the intended three skips and remaining passes.
The Debian chooser timeout is not fixed by this change.
