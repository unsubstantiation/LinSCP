# Incomplete features and development chunks after PR #183

**Reviewed baseline:** `6077dff79d1071fc72190e7d230b13d5e6f57acf` (master,
PR #183). **Date:** 2026-12-02. **Working branch:**
`arena/78e8aef8-linscp`.

This is a source-based backlog refresh, not exhaustive feature certification.
It replaces the scheduling order of the [previous review](incomplete-feature-review-2026-12-02.md),
not its historical record. Findings below were checked against the current
implementation or named feature-boundary documents. Rust, native GUI, emulator
and third-party server execution are not available locally; Cargo is absent.
Static checks and Python tests are not substitutes for those results.

## What is already implemented, and should not be scheduled again

PR #183 contains the native chooser retry/path checks, emulator command-boundary
fix (`android_emulator_ci.py`), independent same-artifact user-image job, and
signed create-only S3 marker publication. Those implementations still need
runtime acceptance. Do not re-list the old unconditional S3 PUT as current code.
S3 conditional protection covers only the marker object, not an entire prefix.

Likewise, old FTPS/TLS field mapping, empty proxy-secret preservation, pane
request generations, sync baseline error propagation and fallible bookmark /
workspace reads have implementations described in the previous review. Android
Keystore and Windows per-user URL registration exist. Neither source presence
nor a historical audit is end-to-end certification.

## Current incomplete-feature list

Priorities below are proposed engineering priorities. Optional protocol/product
expansions should be approved before their explicit safety refusals are removed.

| ID | Priority/type | What is incomplete | Current evidence / development needed |
| --- | --- | --- | --- |
| I1 | P1 code, bounded first fix | Legacy selective-import staging cleanup silently discards deletion failures before session publication. | `lib.rs`, tail of `import_offlineotp_entries`, previously ignored every `remove_file` result. Preserve the original import error, report leftovers and keep trying other owned paths. Never delete possibly published material. |
| I2 | P1 recovery project | Android/legacy selective import journals stores, not staged key/TLS/metadata paths. A crash can leave orphans or added metadata on shared keys. | `backup.rs:542–565` wraps the merge; engine `prepare_selective_merge` passes an empty material-path list to the journal. `stage_offlineotp_key` can backfill metadata on existing keys. Need durable ownership/intents before writes and restart recovery, not a directory-wide sweep. Desktop container import is already transactional. |
| I3 | P2 transfer capability | GUI upload resume, ASCII resume and verified SAF-folder resume are refused. FTP/SFTP resume cannot pin an atomic source snapshot. | `docs/transfer-resume-safety.md`; preserve explicit best-effort consent. Specify supported combinations before adding capabilities. |
| I4 | P2 move capability | Granted-folder-to-remote moves, remote directory moves, cross-server/non-WebDAV directory moves, move masks and overwrite moves have restrictions. | `lib.rs` move handlers and refusal constants, including `GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED`. Need copy/verify/delete semantics, partial-result UX and cancellation safety; never remove an unverified source. |
| I5 | P2 remote desktop | Saved RDP credential handoff is restricted; tunneled SPICE with a separate TLS port is refused; X11/Waypipe jump forwarding is unsupported. External viewers use unauthenticated loopback forwards. | `lib.rs` remote-desktop handlers; `docs/ssh-tunnels.md`; `remote_desktop.rs` password-free ticket policy. Need supported-combination decisions, secure viewer-specific secret handling and independent local-boundary review. Experimental X2Go needs real-server acceptance. |
| I6 | P2 optional auth expansion | GSSAPI KEX and Android system GSSAPI are unsupported; destination settings do not enable jump-host delegation. | `proto/src/gssapi.rs`, `docs/ssh-tunnels.md`, frontend capability defaults. Linux GSSAPI and Windows SSPI exist. KEX/delegation expansion needs protocol design and review; Windows AD, expired tickets and cross-realm behavior need fixtures/evidence. |
| I7 | P2 product decision | S3 temporary session tokens can be supplied for connection but cannot be saved. | `lib.rs`, `handle_save_session`, explicit 400 refusal. Decide token lifetime/persistence policy; if approved, encrypt and implement expiry, keep/clear and backup rules. |
| I8 | P2 interaction design | Queue `Ask` is a refusal rather than an interactive conflict workflow. The multi-source preflight has no production caller; self-copy/overlap protection is wired separately. | `queue.rs`, `check_local_conflicts_and_overlap` and `execute_local_item_with_flags`. Need pending-decision state and destination revalidation, not insertion of a directory-shaped helper into a full-target single-item path. |
| I9 | P2 build reproducibility | No tracked `Cargo.lock`; floating native dependency resolution prevents fixed-input builds. Timestamp controls alone do not establish byte reproducibility. | `git ls-files Cargo.lock` is empty; workflow build-stamp controls exist. Decide lock policy, resolve/review with a real toolchain, require locked CI where appropriate and compare repeated artifacts. |
| I10 | P3 evidence tooling | Some test suites are only historical pointers, and not all Rust modules can be cited by the parity validator. | Existing chunk plan D6 and `check_upstream_parity.py` suite map. Re-measure uncitable modules and dead-suite references; do not reuse the old exact counts as current measurements. |
| I11 | P2 acceptance evidence | Physical-device SAF/share/lifecycle behavior, native desktop/file-manager integration, production servers/proxies, historical Debian upgrades, upstream XML compatibility and security review remain incomplete. | Feature-specific boundary docs and the old plan's evidence table. Add environment-specific evidence; a synthetic frame, mocked route, headless window or isolated KDC proves only its exercised scope. |

### Important scope boundaries, not automatically bugs

Retired standalone CLI/.NET/PowerShell interfaces, recursive SCP D/E streams,
multi-user GUI deployment, extra translation languages and push notifications
instead of polling are recorded scope/expansion decisions. Permissions and
symlinks inside SAF providers also cannot be assumed to have POSIX semantics.
Do not silently implement unsafe approximations to remove a refusal.

The parity validator still reports **187 entries, 78 verified; 119 granular
capabilities, 47 capability gaps**. These are inventory labels, not 47 missing
features. The previous plan partitions those capability gaps into five
code/investigation rows, 32 evidence rows and ten decisions. This review does
not independently certify every row or promote any status.

## Independently reviewable development chunks

| Chunk | Scope | Acceptance / dependency |
| --- | --- | --- |
| **1. Expose failed staging cleanup** | I1, prerequisite safety work for I2 | Original import failure survives; every owned path is attempted; missing files are harmless; diagnostics name/count leftovers and advise inspection; success and uncertain publication never trigger deletion. No claim of crash recovery. **Started below.** |
| **2. Journal selective-import material ownership** | I2 | Predeclare every possible new key/TLS/label/public target before mutation; distinguish existing bytes from added metadata; reject collisions; make staging directory barriers explicit. Do not delete pre-existing/shared keys. Requires review of file and vault APIs. |
| **3. Recover interrupted selective imports** | I2, after chunk 2 | Fault/crash matrix before/after each key, metadata, store and journal publication. Unlock recovery either restores stores and exact owned materials or fails closed. Test restart and recovery interruption on Android/legacy; preserve desktop transactions. |
| **4. Validate merged CI/S3 changes** | Prior PR runtime acceptance | Run the new S3 marker tests red/green; inspect chooser runtime diagnostics; run the identical signed APK on a verified user image. Keep exact run/commit identity. No skip/xfail to obtain green. Can run in parallel. |
| **5. Specify move and resume combinations** | I3–I4 | Publish protocol/provider capability matrix and partial-result contract, then split verified resume and provider moves into separate PRs. Preserve source on cancellation/failed verification. Product decision required for expansions. |
| **6. Viewer and credential choices** | I5–I7 | Separate projects for viewer secrets/two-port tunnels, Kerberos expansion/review, and token persistence. Require explicit security/product decisions and interoperability tests. |
| **7. Interactive conflict workflow** | I8 | Queue decision IDs, cancellation, stale-path/tab refusal and revalidation immediately before write. Otherwise retain documented refusal. |
| **8. Reproducible builds and evidence tooling** | I9–I10 | Toolchain-produced reviewed dependency lock policy; CI enforcement; per-module citation/execution report. Do not hand-author a lockfile or equate legal citations with runtime evidence. |
| **9. External acceptance matrix** | I11 | Track device/provider/server/OS versions, commands and results; keep failures and limitations visible. This is evidence work, not automatic implementation work. |

Chunk 1 is intentionally small enough to review independently. It does not
pretend that adding an error message fixes I2; chunks 2 and 3 are the durable
transaction design and crash-validation work that remains.

## Chunk 2 foundation: durable material-path reservation

Added engine `backup::reserve_selective_merge_material`, requiring the matching
configuration lock, a legacy-capable vault and a prepared authenticated journal.
It validates every requested path, refuses existing or already-reserved targets,
and durably extends the encrypted journal **before** returning permission for a
caller to create files. All paths are validated before publication; an invalid
batch leaves the old journal unchanged. Original store snapshots and earlier
ownership records are retained, not re-snapshotted after intervening writes.
The journal format is unchanged and existing recovery can remove reserved new
paths or backfilled metadata while preserving unowned shared private keys.

Four additional Rust tests cover incremental reservations/reopen recovery,
shared-key preservation, invalid/duplicate/existing-path refusal, commit,
corrupt-journal refusal and matching-lock enforcement. These are source-added
fixtures, **not executed Rust evidence** in this workspace.

**Foundation checkpoint (superseded by the integration below):** the initial
API addition had no service callers. The next implementation threads a locked
context through staging and flushes material before sessions. Chunk 3 still
supplies the full interruption matrix. Advisory locks do not protect against
external writers that ignore the lock; a failed reservation barrier forbids
any target write.

Validation after the foundation change: parity/report consistency, CI test
inventory (753 Rust test attributes), repository hygiene, shared-frontend,
platform-conversion and whitespace checks pass. Python suite: **330 tests,
OK (12 skipped)**. Cargo remains unavailable. In a Rust-enabled environment run
`cargo test -p linscp-engine material_reservation -- --nocapture` before treating
these fixtures as evidence. This does not test power loss or every failed
journal-publication boundary.

### Chunk 2 service integration

All legacy selective SSH, TLS, public-key and label staging now uses a common
publication helper. It reserves absent targets in the encrypted journal before
exclusive creation, tracks a newly opened file before writing (including
partial-write failures), syncs file contents, and flushes key/config directories
before returning to session publication. New random-ID batches check for
collisions before reservation; no reserved batch is unconditionally overwritten
or retried after a creation error. Existing-key reuse reserves only missing
metadata, never its shared private bytes. Non-directory keys paths and unsafe
leaf target types are refused.

The service's locked/quiescent merge wrapper passes its lock to staging. Direct
legacy import helpers also enter the journaled wrapper rather than offering an
unjournaled fallback. Desktop container staging continues to use its existing
container transaction. The engine's existing recovery restores stores first,
then removes reserved material; an unconfirmed reservation prohibits file
creation. Empty key directories may remain; recovery owns files, not whole trees.

The existing metadata test now invokes journal recovery instead of deleting its
own staged files. Two new service tests cover SSH/TLS/public-only material after
vault reopen, and missing-journal/wrong-lock refusal plus committed material
retention. The Android interruption harness now requires new keys to be removed
for selective merge as well as full restore, in its fresh-material fixture.

**Runtime acceptance is still open:** no Rust compilation or emulator run is
available here. These are code and fixture changes, not a claim of validated
crash safety. The full failure/crash/barrier matrix remains chunk 3. The older
753-attribute check above belongs to the foundation checkpoint; the integrated
source inventories 755 test attributes. Post-integration checks passed: parity/report consistency,
CI execution inventory, repository hygiene, shared frontend, platform conversion,
Android smoke shell syntax and whitespace. Python suite: **330 tests, OK
(12 skipped)**. Run the service `legacy_` regressions and engine
`material_reservation` tests in CI, then the packaged Android backup smoke.
External writers ignoring the lock remain excluded by the contract.

## Chunk 3: recovery boundary fixtures (runtime still pending)

Added three engine regression tests:

- `selective_merge_recovery_matrix_covers_partial_material_and_store_publication`
  models seven persisted boundaries: reserved-but-absent paths, an empty file,
  successive partial SSH/metadata/TLS files, then one/all changed configuration
  stores. Each case reopens the vault, restores every original store, removes
  only reserved paths, preserves the shared private key and checks idempotence.
  This is a state matrix, not a process-kill/power-loss test.
- `selective_material_recovery_refuses_unsafe_target_then_retries_idempotently`
  substitutes a directory containing unowned data for a reserved leaf. Recovery
  restores stores, can remove earlier owned material, then fails closed and
  keeps the journal. After the fixture owner removes the obstruction, recovery
  completes idempotently. It never recursively deletes unknown contents.
- `selective_material_process_death_after_partial_write_recovers_on_reopen`
  launches a Linux/Windows test subprocess, reserves new SSH/missing metadata,
  writes and syncs a partial file while leaving it open, and waits. The parent
  uses a bounded readiness timeout, kills/reaps the child and reopens under the
  configuration lock to recover. Shared material and original sessions must
  survive. This is a process-death fixture, not simulated power loss.

Strengthened the existing service host-key publication failure test to import
an SSH key before injecting the failure after session publication. Recovery must
now restore sessions **and** leave no newly staged material. The Android harness
was already strengthened by chunk 2; it has not run for this working tree.

All new Rust tests remain **uncompiled and unexecuted locally** (no Cargo).
The CI inventory now counts 758 Rust test attributes. Parity/report consistency,
repository hygiene, shared-frontend, platform-conversion, Android shell syntax
and whitespace checks pass. Python tooling suite: **330 tests, OK (12 skipped)**.
These results do not exercise the Rust crash fixtures. A focused Rust command
for the new engine cases is:

```sh
cargo test -p linscp-engine selective_ -- --nocapture
cargo test -p linscp-service legacy_merge_hostkey_publication_failure -- --nocapture
```

### Reservation publication/barrier fault injection

The production reservation path now delegates only atomic replacement and
configuration-directory sync through private injectable closures. Production
still uses the real platform implementations. A new test runs three failure
points through that same validation/encoding path: before replacement, an error
after a real complete replacement, and directory-sync failure after successful
replacement. It checks the sync call ordering, decodes the surviving journal,
retains the original store snapshot and earlier ownership reservation, and
reopens and recovers successfully with no newly requested target created. This
models a failed barrier; it does not simulate actual storage power loss or
prove the platform atomic-write implementation. The existing failed store-sync
recovery test now uses an incremental reservation, checking that a store barrier
failure retains new material and the journal for a subsequent recovery attempt.

Post-change parity/report, CI execution inventory, repository hygiene,
shared-frontend, platform-conversion and whitespace checks pass. The Python
suite remains **330 tests, OK (12 skipped)**. Rust execution remains unavailable
locally, so the failure fixtures are not yet validated runtime evidence.

### Selective recovery interruption and service I/O faults

The selective subprocess fixture now runs two killed children in sequence. The
first publishes partial material and changed sessions; the second restores the
original stores, completes the real directory barrier, then signals readiness
before material cleanup. The parent kills/reaps each child with a bounded
readiness timeout, checks the journal and key remain, and finally reopens under
the configuration lock to complete recovery. This adds a selective recovery
interruption boundary; it still does not cover every service crash point.

The real service publication helper also has private injectable write/sync
boundaries (production uses `write_all`/`sync_all` and platform directory sync).
A new service test injects a partial write, keys-directory barrier failure and
configuration-directory barrier failure. It checks ownership is tracked before
writing, publication stops at the failure, directory ordering is preserved, and
journal recovery removes both written and reserved-but-absent targets. These
fixtures remain uncompiled and unexecuted locally. The CI inventory is now
760 Rust test attributes.

Still open: actual process termination at every service publication boundary,
runtime execution of the new fault-injection tests, and final
Linux/Windows/Android verdicts. Neither the
persisted-state matrix nor existing historical CI runs establish these new
behaviors. No ledger status is promoted. The CI inventory now counts 759 Rust
test attributes; the earlier 758 count precedes this additional test.

### Shared-key metadata review follow-up

A focused review found that legacy private-key reuse could silently keep an
existing public key conflicting with the imported public field. The staging
path now compares existing public text before any label backfill/reservation
and refuses a mismatch, consistent with the desktop staging conflict policy.
This is an exact-text comparison, not a new SSH-key parser: differing comments
or formatting can require deliberate reconciliation. Existing key bytes and
metadata are never overwritten to resolve the conflict.

Added `legacy_shared_private_key_rejects_conflicting_public_metadata_before_backfill`:
conflict must leave key/public bytes and the journal unchanged, create no label,
and track no created files; a matching public field may backfill only the absent
label, which recovery removes without changing the shared pair. This Rust
fixture remains uncompiled/unexecuted locally. Static parity/report, CI test
inventory (761 attributes), hygiene and whitespace checks pass. Runtime
validation is still blocked, and draft PR #184 must remain unmerged until that
validation is obtained.

### Cumulative reservation limit fixture

Added `material_reservation_enforces_cumulative_limit_without_losing_prior_ownership`
to exercise the existing aggregate record bound across multiple reservation
calls. It checks that a batch exceeding the remaining capacity leaves the sealed
journal unchanged, a fitting final batch succeeds, overflow at capacity fails,
and an empty batch does not rewrite the journal. Reopened-vault recovery must
still restore the original sessions and remove earlier staged material. No
production behavior changed. Static parity/report, hygiene, whitespace and CI
test inventory checks pass (762 Rust attributes); this additional Rust fixture
is not compiled or executed, and does not remove the runtime acceptance blocker.

## Runtime validation handoff

Implementation and recovery fixtures were committed/pushed as `193074f` on
`arena/78e8aef8-linscp`. The workspace has neither Cargo nor rustc. Both attempted
workflow dispatches below failed with HTTP 403, `Resource not accessible by
integration`; neither command started a CI run. No compiled/runtime verdict is
claimed for this implementation. An operator with Actions dispatch permission
can run:

```sh
gh workflow run debian-build.yml --ref arena/78e8aef8-linscp
gh workflow run windows-build.yml --ref arena/78e8aef8-linscp
gh workflow run android-build.yml --ref arena/78e8aef8-linscp
```

The Android command is a suggested next step, not an attempted dispatch in this
handoff. A branch dispatch uses the unsigned Android job; master-only release
checks retain their guards. Review compiler results and the new `legacy_`,
`material_reservation`, and `selective_` fixtures before moving to further
capability work. Reconnect/adjust the GitHub integration's Actions permissions
if authorized dispatch through the agent is required; Git push itself succeeded.

## Chunk 1 implementation in this branch

`finish_offlineotp_import` now dispatches cleanup only on a failed import before
any session publication attempt. `cleanup_unpublished_import_files` attempts
all tracked paths in reverse staging order, ignores only `NotFound`, and
appends a bounded error summary (eight detailed failures plus a total count)
to the original import error. It advises inspection before retrying. It uses
leaf `remove_file`, never recursive tree deletion or a sweep of the vault.

Four Rust tests cover:

1. reverse-order cleanup that continues after a permission failure;
2. real temporary-file cleanup, missing targets and an unowned existing key;
3. preserving original errors and retaining material after publication attempts
   or successful standalone-key import;
4. bounded details with all deletion failures counted.

These tests do not cover keys never added to `created_files`, partial writes
inside the platform helper, a process death, or failures in earlier per-attempt
collision cleanup. Those remain part of the ownership/recovery project. They
also do not guarantee unlink durability: directory sync and restart ownership
are not added by this chunk.

**Validation status:** Rust is uncompiled/unexecuted locally because Cargo is
absent. Run in a Rust-enabled environment:

```sh
cargo test -p linscp-service unpublished_import_cleanup -- --nocapture
cargo test -p linscp-service import_completion_only_cleans -- --nocapture
cargo test -p linscp-service legacy_merge_conflict_removes_backfilled_existing_key_metadata -- --nocapture
```

The generated parity report is refreshed solely to move source-line links after
the new code/tests; no feature status is upgraded. Final parity, CI execution,
repository hygiene, shared-frontend, platform-conversion and whitespace checks
passed; the CI inventory counts 749 Rust test attributes. Python tooling suite:
**330 tests, OK (12 skipped)**. These results do not compile the Rust additions.
A GitHub master run listing returned only older
`c01fc50` runs (four successful workflows, Android failed); none establishes a
verdict for reviewed baseline `6077dff` or this branch. No new runtime CI
success is claimed here.
