# Incomplete features after PR #188

Baseline: `7c3d800ea0ddafa3c92edafd8b00def7d65d92c6` (master).
Date: 2026-12-02. Branch: `arena/c59ca0b8-sshboss`.

## Current chunk-2 handoff

Implemented source coverage: 30 service SSH/TLS publication crash cases,
eight shared-key metadata-backfill crash cases, four sequential engine
staging/recovery deaths, and unsafe-directory/Unix-symlink recovery refusal.
The concrete packaged GTK failure was diagnosed through check annotations and
the selector now supports the observed unnamed focused editable text input.
Linux/Windows have four separately attributed exact/nonempty recovery gates.
A Python workflow regression case protects their filters, failure propagation
and timeout. Diagnostic waiting is bounded and chooser-value-free.

**Not yet accepted:** no local Rust compilation/execution; packaged GTK must
rerun through restore/rekey; baseline Android user-image success is not branch
acceptance; power-loss testing is not simulated by subprocess termination.
Do not add further coverage merely to substitute for these runtime gates.
Earlier sections below record incremental findings and may describe superseded
case counts or then-unavailable diagnostics; the latest checkpoint takes
precedence. No feature-ledger verification was promoted.

This is a bounded source audit, not exhaustive certification. It supersedes
the scheduling order of [the previous audit](incomplete-feature-audit-ca3842d.md),
not that document's historical observations. Cargo/rustc remain unavailable
locally. Source tests, static consistency, compiler execution, native acceptance
and production interoperability must be reported separately.

## Already landed — do not count as absent features

PR #188 unified queue snapshot/single-retry/retry-all eligibility and added
missing-stage regression assertions. This is now implemented; an eligibility
hint is still not source authentication or guaranteed future executability.
PR #187 delivered upload-resume refusal wording/partial-preservation tests,
eleven service crash boundaries, chooser metadata diagnostics and the signed
APK ZIP-envelope/digest handoff. PRs #184–186 delivered legacy material ownership
journaling, chooser path verification and named-case citation tooling. Desktop
container transactions predate these. Do not reimplement those mechanisms based
on stale audit tables. Native GTK execution, same-artifact Android acceptance,
additional crash permutations and power-loss testing remain distinct gaps.

Conditional S3 marker publication protects one object, not a prefix. Keystore,
Windows URL registration, FTPS mapping, proxy-secret preservation and pane
request-generation handling exist; old absence claims must not be resurrected.
Resume/move contracts and refusal tests do not enable unsupported operations.

## Remaining work, sorted into independent chunks

Priorities are proposed engineering priorities. Execution begins with the
smallest source-confirmed API gap, while P1 runtime work should proceed in
parallel on appropriate infrastructure. Product/security expansions require
explicit capability decisions before removing fail-closed guards.

| Chunk | Priority / kind | What remains incomplete | Development / acceptance |
| --- | --- | --- | --- |
| **1. Explain blocked queue retries** | P2 API diagnostics | JSON reports retryable=false without distinguishing lifecycle, cleanup already started or unavailable owned staging. `queue.rs` now has one eligibility rule, but no blocker explanation. | Add stable non-secret blocker codes derived from the same rule, preserving eligibility and original transfer/cleanup errors. Test precedence, null when eligible, and missing-stage integration. **Started below.** |
| **2a. Complete recovery/runtime acceptance** | P1 runtime + targeted tests | Eleven service process-death stops exist, not every TLS/shared metadata/per-file/recovery-death permutation or power-loss case. | Run engine/service Linux/Windows suites and packaged Android recovery; add omitted combinations as separate PRs. Preserve original/shared bytes, replaced sessions, protected stores and committed key readability. Process termination is not power-loss proof. |
| **2b. Native restore chooser reliability** | P1 investigation | Strict focused Location selector, verified path entry and value-free metadata diagnostics exist; prior native fixture timed out. | Inspect exact GTK focus/name/role diagnostics and selected-file delivery in a real packaged run. No unbounded retries, cancellation-as-success or speculative selector relaxation. |
| **2c. Same-artifact Android user-image acceptance** | P1 runtime | Dedicated archived APK/manifest handoff now exists; Actions transfer and identical signed APK on a non-debuggable image need current acceptance. | Inspect baseline run before changing transport again; distinguish transfer/install/runtime failures. Preserve exact artifact ID, digest and signing/master guards. |
| **3. Reproducible native builds** | P2 build | No tracked Cargo.lock; dependency ranges float. | Reviewed toolchain-generated lock policy, locked CI where appropriate and repeated-artifact comparison. Never fabricate dependency resolution. |
| **4a. GUI upload resume** | P2 capability expansion | GUI upload, ASCII and verified SAF resume remain refused; FTP/SFTP cannot pin an atomic source snapshot. | Follow `resume-capability-contract.md`: select one protocol, owned checkpoint/stage, immutable-source/part checks, concurrent ownership and conditional publication. Range GET does not establish WebDAV write-range support. |
| **4b. Safe provider and directory moves** | P2 provider/capability design | SAF-to-remote lacks conditional source deletion; cross-server/non-WebDAV directory, masked and overwrite moves restricted. | Follow `safe-move-contract.md`: delete only exact verified source identity/version, explicit partial/unknown outcomes, cancellation/retry semantics and selected-leaf manifests. No generic copy/delete fallback. |
| **5. Interactive conflicts** | P2 queue/UI project | Queue Ask refuses rather than holds a pending user decision; multi-source preflight lacks production wiring. | Decision identity/state, polling/UI, cancellation and stale-destination revalidation immediately before mutation. Retain overlap/self-copy checks. |
| **6a. Viewer/tunnel combinations** | P2 optional security expansion | Separate-port SPICE tunnels, X11/Waypipe jump forwarding and saved RDP credential handoff restricted. | Approve combinations and local trust model; secure viewer-specific credential channels, multiple forward lifetimes and cleanup. Never plaintext passwords in argv/tickets. |
| **6b. Kerberos extensions** | P2 optional protocol/security | GSSAPI KEX unsupported; Android lacks system GSSAPI; destination settings do not imply jump delegation. | Threat model before expansion; AD/cross-realm/expired-ticket acceptance for existing Linux GSSAPI/Windows SSPI separately. |
| **6c. Saved temporary S3 tokens** | P2 product decision | Connect-time tokens exist but save/export refuses persistence. | Decide lifetime/storage policy; if approved add encrypted keep/clear, expiry UX and backup rules. |
| **7. External acceptance and UI explanation** | P2 evidence / follow-on UI | Physical SAF/share/lifecycle, desktop/file managers, production servers/proxies, upstream XML, Debian upgrades and independent security review remain. New retry blocker codes are not yet rendered as localized help. | Exact artifact/environment/commands/results; integrate blocker help with translations and accessibility separately. Do not count pointers, mocks or loopback fixtures as broad runtime proof. |

The ledger remains 187 entries / 78 verified, 119 granular capabilities /
47 gaps; gaps mix implementation, evidence and scope. Retired standalone CLI,
.NET/PowerShell, recursive SCP directory streams, extra languages and multi-user
GUI deployment are scope decisions, not newly approved work.

## CI attribution

Initial inspection found the five **7c3d800** workflows unfinished:
[Windows 47080942264](https://github.com/unsubstantiation/SSHBoss/actions/runs/47080942264),
[Debian 47080942156](https://github.com/unsubstantiation/SSHBoss/actions/runs/47080942156),
[Android 47080942176](https://github.com/unsubstantiation/SSHBoss/actions/runs/47080942176),
[backup 47080942155](https://github.com/unsubstantiation/SSHBoss/actions/runs/47080942155),
[X2Go 47080942269](https://github.com/unsubstantiation/SSHBoss/actions/runs/47080942269).
Debian was pending; the others were in progress. No verdict or branch validation
is inferred. Historical failures retain their previous baseline identity.

## Chunk 1 implementation

Added nullable `retry_blocked_reason` to task JSON; it carries stable codes,
not exception messages, filesystem paths or credentials:

| Code | Meaning |
| --- | --- |
| `task_not_failed_or_cancelled` | Queued, running, completed or unrecognized task lifecycle cannot be retried. |
| `cleanup_started` | A failed/cancelled task's staging cleanup has begun; remaining bytes may be incomplete. |
| `staging_unavailable` | Failed/cancelled, cleanup untouched, but owned upload staging does not currently exist or cannot be inspected with the existing existence check. |
| null | No current blocker under the existing eligibility rule. |

Precedence is lifecycle, then cleanup, then staging. The authoritative predicate
now returns a reason; both retry endpoints derive eligibility from absence of a
reason. JSON computes it once for both fields, avoiding a second staging probe
and contradictory fields within one row. Original transfer and cleanup errors
are untouched. Old clients can ignore the new field; no request schema/status
or retry eligibility is intentionally changed. Codes are not localized prose.

Extended the existing lifecycle/staging/JSON fixtures and service missing-stage
fixture with blocker assertions. They remain server-state cases, not GUI or
production evidence. Eligibility remains a current-state hint: paths may change
after snapshot; execution retains source/destination guards. It is not source
identity, content integrity, automatic resume or approval for unsafe moves.
The existence probe retains its prior Path::exists semantics, including its
limitations; no symlink or remote-provider guarantee is added.

Required runtime commands on Linux/Windows:

```sh
cargo test -p sshboss-service retry_eligibility_tests -- --nocapture
cargo test -p sshboss-service queue_failed_upload_keeps_staging -- --nocapture
cargo test -p sshboss-service queue_ -- --nocapture
```

No Cargo/rustc is available locally: implementation and Rust assertions remain
uncompiled/unexecuted here. No ledger verification status or transfer capability
is promoted by this increment.

Validation: **339 Python tests, OK (12 skipped)**; parity/report, CI execution
inventory (767 Rust attributes), hygiene, shared frontend, platform conversion
and whitespace checks pass. Rust/native/provider tests were not run locally.

## Chunk 2 implementation checkpoint: later TLS publication failures

Extended the real service import subprocess fixture with an occurrence selector
for its existing cfg(test), thread-local crash hook. The selector skips only
matching boundary names and is armed in the fixture child, not from production
environment variables. The child now imports SSH plus a separate FTPS session
with distinct CA certificate, client certificate and private-key blobs.

The existing eleven stops remain. Five additional cases select the final TLS
private-key batch at reservation, exclusive create, write/sync, keys-directory
sync and config-directory sync: **16 process-death cases across 11 boundary
names**. Earlier SSH material and both TLS certificates have already been staged.
Pre-recovery assertions distinguish two versus three TLS files, a reserved but
absent final target, an empty newly created file and non-empty written material;
sessions must still be unpublished at these additional stops. Rollback must
remove all newly owned SSH/TLS paths, preserve the unrelated shared key and
restore original sessions, host keys, presets and reconnect bytes. Post-commit
checks now also reopen/decrypt all three TLS references and compare exact source
bytes. These placeholder blobs test storage/interchange, not TLS handshakes or
certificate validation.

Child plaintext source files now live under the parent-owned target fixture
root, so forced termination does not leak a separately allocated source temp
directory. The parent still kills/reaps on readiness timeout and cleans its
entire fixture root. No journal/store format or production behavior changed.
This does not cover every file permutation, metadata backfill or power loss.

Required Linux/Windows runtime gate:

```sh
cargo test -p sshboss-service legacy_import_process_death -- --nocapture
cargo test -p sshboss-service legacy_ -- --nocapture
cargo test -p sshboss-engine selective_ -- --nocapture
cargo test -p sshboss-engine material_reservation -- --nocapture
```

Cargo/rustc and native GUI/emulator tools remain unavailable locally. The new
fixture is **uncompiled/unexecuted** here. Current baseline workflow job metadata
still has Linux/package and signed Android jobs unfinished, so there is no new
GTK or user-image diagnosis to justify another selector/transport change. Chunk
2b/2c and compiler/native acceptance remain open; this checkpoint implements the
TLS-specific missing source coverage in 2a, not completion of all chunk 2 work.

Validation after this checkpoint: **339 Python tests, OK (12 skipped)**;
parity/report, CI inventory (767 Rust attributes), hygiene and whitespace checks
pass. No Rust/native/provider execution or ledger status promotion.

## Chunk 2 continuation: every material file and referenced shared metadata

The service subprocess matrix now selects every create/write occurrence across
all six newly owned SSH/TLS files and every reservation/directory-sync batch:
**30 cases across the same 11 boundary names** (supersedes the 16-case checkpoint).
Expected file counts are derived from the selected occurrence; TLS suffix counts
and empty-create checks distinguish the intended persisted state before recovery.

The preserved key is now referenced by the original saved session and has both
public and label sidecars. Every recovery case must preserve their exact bytes,
retain the saved reference and decrypt the original private key after vault
reopen. Rollback leaves exactly these three existing files, not the newly owned
files. This adds referenced shared-metadata preservation coverage, not a test of
missing-sidecar backfill or recovery-time process death.

Updated baseline workflow evidence (not execution of this branch's changes):
Android run 47080942176 completed successfully, including signed APK producer
144164567508 and user-build-image acceptance 144183518285. Windows, cross-OS
backup and X2Go runs listed above also completed successfully. Debian run
47080942156 passed Linux checks/unit tests (144166213301) but failed packaged
native lifecycle step "Exercise native session editing, backup, restore and
rekey" (144166213716). The failure log could not be downloaded: its redirected
Actions log host is inaccessible from this workspace. There is therefore no
new detailed GTK diagnosis and no speculative selector change. Native Linux
acceptance remains open; baseline Android success does not validate unbuilt
branch changes. No workflow guards were weakened or bypassed.

Continuation validation: 339 Python tests passed (12 skipped); parity/report,
767-attribute CI inventory, hygiene and whitespace checks passed. Cargo/rustc
remain absent: the 30 Rust subprocess cases are not locally compiled or run.
Recovery-time death, metadata-backfill permutations, native Linux diagnosis and
power-loss acceptance remain unfinished chunk-2 work.

## Chunk 2 continuation: death during owned-material cleanup

Extended the engine selective-material subprocess fixture with a third stop:
after recovery deletes a journal-owned private-key path and syncs its directory,
but before deleting the next owned public metadata path. Unlike the earlier
store-barrier stop, this invokes the public recovery wrapper and interrupts its
real record loop. The hook is cfg(test), thread-local, fixture-armed and has no
production environment control. The existing staging and store-recovery stops
remain. The metadata is now actually created before staging death, so the final
stop leaves cleanup observably partial: key absent, metadata still present,
original sessions restored, encrypted journal still pending and shared original
key untouched. A fresh vault reopen and recovery must remove the remaining
owned metadata, preserve shared bytes and clear the journal; a subsequent call
must return false. This is process-death/idempotence coverage, not power-loss
proof or every recovery record permutation.

Required execution on Linux and Windows:

```sh
cargo test -p sshboss-engine selective_material_process_death -- --nocapture
cargo test -p sshboss-engine interrupted_restore_and_interrupted_recovery -- --nocapture
```

The new Rust path remains uncompiled/unexecuted locally because Cargo/rustc are
unavailable. Static checks do not replace these runtime gates.

Validation: 339 Python tests passed (12 skipped); parity/report, CI test inventory
(767 Rust attributes), hygiene and whitespace checks passed. Native GTK and
branch-specific Android acceptance remain separate outstanding runtime work.

## Chunk 2 continuation: missing-sidecar backfill across process death

Expanded the existing backfill rollback fixture into eight subprocess cases:
reservation, create/write of each missing sidecar, both directory sync barriers,
and committed publication. The imported private bytes already exist, while the
public and label files do not. The fixture verifies reuse of the existing vault
ID and ownership of exactly the two newly created sidecars. Before recovery,
file counts and empty-create checks identify the interrupted boundary. After a
fresh vault reopen, rollback must retain the exact encrypted private-key bytes
and original sessions while removing only sidecars. Committed publication must
instead preserve readable private/public bytes and the expected label. Repeated
recovery must return false. The existing conflicting-public-metadata fixture
continues to cover refusal before backfill.

Run on Linux/Windows:

```sh
cargo test -p sshboss-service legacy_staged_existing_key_metadata -- --nocapture
cargo test -p sshboss-service legacy_shared_private_key -- --nocapture
```

These source assertions remain uncompiled/unexecuted locally (no Cargo/rustc).
They do not establish power-loss durability, native GTK behavior or branch APK
acceptance, and do not promote feature-ledger verification.

Backfill checkpoint validation: 339 Python tests passed (12 skipped); parity,
CI inventory (767 attributes), hygiene and whitespace checks passed.

## Chunk 2b continuation: bounded value-free chooser timeout

The focused Location wait previously invoked the generic desktop timeout dump
before its redacted chooser metadata report. That generic dump includes names
from the wider desktop tree and is inappropriate for this diagnostic path.
Introduced `wait_for_location` with an injectable monotonic clock, bounded sleep
and a chooser-scoped metadata callback. The native fixture now uses it directly:
on timeout it emits only existing classified role/focus/editability metadata,
not the generic dump. Success returns the same selected widget, with unchanged
strict Location identity/focus checks, exact path readback and Open acceptance.
No extra retries or selector relaxations were introduced. Other lifecycle waits
still use their existing diagnostics; this change does not certify those dumps.

Two unit cases check the deadline/final partial sleep and single diagnostic
report, successful return without diagnostics, and invalid wait parameters.
Focused chooser suite: 11 tests passed. This is diagnostic hardening, not a
claim that the native GTK timeout is fixed; packaged native acceptance and its
failure-log diagnosis remain required.

Chooser checkpoint validation: 341 Python tests passed (12 skipped); repository
hygiene and whitespace checks passed. No native GTK, Rust or Android execution
was available for this checkpoint.

## Chunk 2 continuation: all material removed while journal remains pending

The selective-material subprocess fixture now has four sequential death points:
staging, store rollback barrier, first owned-key deletion, and final owned
metadata deletion. The fourth stop occurs after the final deletion's directory
sync, through the same test-only real-record hook, before journal retirement.
Pre-reopen assertions require both owned paths absent, exactly the shared key
remaining, original sessions restored and the journal still pending. A fresh
recovery then exercises the already-absent-record no-op path for both entries,
finishes journal cleanup and permits another no-op recovery. Shared bytes must
remain unchanged at every intermediate stop. The four stops are process-death
coverage, not simulation of power failure or every possible journal boundary.

Rust execution gate remains:
`cargo test -p sshboss-engine selective_material_process_death -- --nocapture`.
Cargo/rustc remain unavailable locally; this new stop is uncompiled/unexecuted.

Checkpoint validation: parity/report, 767-attribute CI inventory, hygiene,
whitespace and 11 chooser unit tests passed. The separate Python parity-inventory
unit run exceeded the tool timeout and later exited; its final result was not
captured, so no passing verdict is claimed for that invocation. The preceding
full Python checkpoint remains 341 passed with 12 skipped; it predates this
additional Rust fixture stop.

## Chunk 2 continuation: named Linux/Windows recovery gate

Added a named `Exercise selective recovery process-death boundaries` step to
both Debian's Linux-checks job and Windows's build job, before their full unit
suites. It runs the engine partial-cleanup/recovery-death fixture, service
SSH/TLS publication matrix and service missing-sidecar backfill matrix using
fully qualified exact lib-test filters and uncaptured output. The step fails
on the first failed command and has a 20-minute bound; individual child waits
retain their existing bounds. Full workspace tests remain in place, so this is
a deliberately repeated, separately attributable acceptance gate, not expanded
platform capability or proof of execution. No trigger, dispatch authorization,
signing policy or protected-branch guard was changed. These new workflow steps
have not run on this branch; do not merge solely to obtain their results.

Local validation: CI execution inventory (767 Rust attributes), hygiene and
whitespace checks passed; 13 CI-execution Python tests passed. Exact Rust test
commands remain unexecuted locally because Cargo/rustc are absent.

Full Python suite after CI wiring: 341 tests passed (12 skipped). This also
supersedes the earlier uncaptured parity-inventory Python invocation; it does
not supply Rust, GTK or branch-specific Android execution evidence.

## Chunk 2 continuation: reject empty exact-filter CI passes

The three focused recovery commands on each OS now use the opt-in
`run_cargo_ci.py --require-one-test` mode. Cargo normally reports success for a
filter matching zero tests. This mode requires a cargo test lib invocation with
`--exact` after the harness separator, and one successful summary containing
exactly one passed test, zero failed and zero ignored tests. Missing, duplicate,
ignored, zero-test or unrecognized summaries fail closed; ordinary wrapper
commands retain their prior behavior and compiler/test failures keep their exit
code. A changed Rust summary format requires review rather than silent success.
Five Python cases cover success/argument stripping, empty or unexpected results,
original failure status, unchanged generic commands and invalid strict usage.
This protects future execution attribution; it is not Rust runtime evidence.

Validation: the first full Python run correctly rejected the new test suite
because it lacked a named workflow invocation. Added that invocation to Debian's
Python checks; the final full run passed **346 tests (12 skipped)**. Hygiene,
CI inventory and whitespace checks pass. Rust/native execution remains pending.

## Chunk 2 continuation: substituted TLS targets during recovery

Extended the existing unsafe-target retry fixture on Linux/Android to cover a
reserved TLS path substituted with either an external-file symlink or a dangling
symlink. After earlier store rollback and owned public-file cleanup, recovery
must reject each link, leave the encrypted journal byte-identical and pending,
preserve the link itself and external sentinel bytes, and not create a dangling
target. Only fixture code removes the substitutions. The vault is then dropped
and reopened before retry; successful recovery and a following no-op remain
required. Existing directory-substitution refusal still runs on Windows as well;
Unix symlink cases are explicitly cfg-scoped, not claimed as Windows evidence.

Both named recovery CI steps now also invoke this unsafe-target fixture with
exactly-one-test enforcement. No production recovery behavior was relaxed.
Execution gate:
`cargo test -p sshboss-engine selective_material_recovery_refuses_unsafe_target -- --nocapture`.
As before, no local Cargo/rustc is available, so Rust assertions remain
uncompiled/unexecuted. No power-loss or native chooser acceptance is inferred.

Substitution checkpoint validation: 346 Python tests passed (12 skipped);
parity/report, 767-attribute CI inventory, hygiene and whitespace checks passed.

## Chunk 2b: diagnosed GTK accessible-name mismatch

Although the redirected raw Actions log remains inaccessible, the GitHub REST
check-annotations endpoint is available:
`repos/unsubstantiation/SSHBoss/check-runs/144166213716/annotations`.
It records both native attempts failing at the focused-location wait, with
`role=text, label=unnamed, focused=True, editable=yes`. Thus the new baseline
provides a concrete selector mismatch, not only a timeout. This supersedes the
earlier statement that detailed native diagnosis was unavailable.

Updated `focused_location_entry` to recognize the observed unnamed `text` shape
as well as named Location entry/text nodes. The caller still scopes showing
nodes to the selected chooser, explicitly activates its window and sends Ctrl+L
before selection. Focus, editable interface and exactly-one-candidate checks
remain mandatory; unnamed entry/password nodes, named search inputs, stale,
unfocused, readonly and ambiguous nodes remain rejected. Exact written-path
readback and enabled Open-button checks remain unchanged. Added assertions for
the observed unnamed node and ambiguity/refusal permutations. No broader role
fallback, retry increase or cancellation-as-success was added.

This addresses the observed source mismatch; a packaged GTK run is still needed
to validate selection and the entire restore/rekey lifecycle. Annotations from
the baseline are diagnosis, not execution of these branch changes.

GTK selector checkpoint: 346 Python tests passed (12 skipped); hygiene and
whitespace checks passed. Native GTK and Rust execution remain unavailable here.

Consolidated checkpoint: added a workflow regression assertion for all four
exact/nonempty recovery commands on Linux and Windows, fail-fast shell behavior
and timeout. Final Python run: **347 tests passed (12 skipped)**. Rust/native
acceptance remains pending as summarized at the top of this audit.
