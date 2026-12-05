# Incomplete features after PR #191

Baseline: `5e574c103b4226d457174cfd4bbab13d634f8819`.
Branch: `arena/cdd76a5f-sshboss`. Date: 2026-12-02.

This bounded audit supersedes scheduling in the
[3ac8283 audit](incomplete-feature-audit-3ac8283.md). It separates actual defects,
unfinished capability projects, evidence gaps and optional scope. It is not
exhaustive feature or security certification.

## Already landed — not missing development

PR #191 landed individual retry refusal reporting, Cargo resolution capture,
S3 sidecar ownership/reload and process-death fixtures, exact verified completion
manifests, completion-response validation and persisted completion-intent replay
refusal. SAF version-bound read/delete outcome contracts exist but have no real
provider implementation. GUI upload resume and SAF-to-remote moves remain refused.
Do not count contracts as capability enablement, or source fixtures as execution.

PRs #189–190 already delivered localized retry-blocker explanations and GTK
unnamed-text selector support. The [ac42a98 runtime record](runtime-acceptance-ac42a98.md)
contains actual Linux/Windows recovery/native, signed Android user-image and
Debian acceptance. The [3ac8283 record](runtime-acceptance-3ac8283.md) records
later desktop successes and split Android results: user-image success does not
erase userdebug DevTools-socket refusal. Neither record validates this baseline.

## Ordered chunks

| Chunk | Priority / kind | Incomplete work and acceptance |
| --- | --- | --- |
| **1. Repair absent S3 sidecar adoption** | P1 regression | Current Linux/Windows/Android host tests fail on the first ownership acquisition. Caller expects NotFound from an opener that intentionally collapses errors. Distinguish absent sidecars without accepting dangling links or directories, preserve locked reload and run the exact fixture. **Source fix started below.** |
| **2. Execute current recovery/native/device gates** | P1 acceptance | Rerun the corrected Rust fixture/full HTTPS integration, desktop native gates and exact signed APK checks. Diagnose baseline failures before expanding features. Userdebug socket refusal remains a distinct security/environment investigation. Power-loss testing requires isolated external infrastructure, not process kills. |
| **3. Adopt reviewed dependency locking** | P2 build | CI now captures generated Cargo.lock plus tool/commit/hash provenance, but there is no tracked reviewed lock or locked-build policy enforcement. Retrieve/review a real generated graph, reconcile platforms with Cargo, apply --locked through direct/Tauri builds and compare clean unsigned payloads. Capture alone is not reproducibility. |
| **4a. Finish conditional GUI upload resume** | P2 capability | Internal S3 safety primitives are not a GUI capability. Still needs source snapshot/identity strategy, conditional destination publication, durable reconciliation for completion intent and queue/UI integration. Old clients do not honor the new marker. Keep FTP/SFTP/ASCII/directory/SAF refusals until their independent contracts are satisfied. |
| **4b. Implement actual provider-safe moves** | P2 capability | Default-refusing versioned-read/conditional-delete interfaces exist; Android DocumentsContract does not automatically supply atomic version comparison. Need real provider support, bounded capture with immutable token, verified destination, durable deleted/conflict/unknown reconciliation and cancellation. Directory/masked moves additionally need per-leaf manifests. Never substitute stat/delete. |
| **5. Interactive queue conflicts** | P2 queue/UI | Ask refuses rather than holding a pending decision. Add decision identity/state, cancellation, polling/UI and revalidation immediately before mutation. Retain overlap/self-copy guards. |
| **6. Optional protocol/security scope** | Product decision | Viewer/tunnel combinations, safe credential handoff, GSSAPI KEX/Android Kerberos and saved temporary S3-token persistence need approved threat models and lifecycle policies. No argv passwords or plaintext workaround. |
| **7. External interoperability** | Evidence | Physical SAF/share/lifecycle, production servers/proxies, AD/cross-realm, file managers, upgrade variants and independent security review need exact environment/artifact results. Emulator/loopback coverage is bounded. |

Retired standalone CLI/.NET/PowerShell, recursive SCP streams, extra languages
and multi-user deployment are scope choices, not automatically approved work.
Conditional S3 marker publication is not a prefix-wide transaction.

## Concrete baseline failures

All following runs target exactly 5e574c1, not this branch:

- [Windows 47275172550](https://github.com/unsubstantiation/SSHBoss/actions/runs/47275172550),
  job `144847064843`: focused recovery step failed.
- [Debian 47275172476](https://github.com/unsubstantiation/SSHBoss/actions/runs/47275172476),
  Linux job `144847064452`: focused recovery step failed. Package job
  `144847064777` was still running at inspection; no verdict inferred.
- [Android 47275172488](https://github.com/unsubstantiation/SSHBoss/actions/runs/47275172488),
  producer `144847064965`: host Rust suites failed. Unsigned job and user-image
  job were skipped, not device failures or successes.

REST check annotations for all three failed jobs identify
`s3::cleanup_sampling_tests::vault_checkpoint_roundtrip_and_lock_failure` at
`s3.rs:2808`, with `Cannot open S3 checkpoint under ownership lock.` Sources
compiled remotely before this runtime panic; the changed fix here remains
uncompiled locally (no Cargo/rustc). Backup `47275172486` and X2Go `47275172500`
succeeded, not substitutes for the failed Rust gate.

## Chunk one diagnosis and implementation

`open_private_file_no_follow` intentionally maps every unsuccessful optional
OS opener result to an Io Other error, including absence. Its caller's
NotFound match is therefore unreachable for ordinary missing files. The lease
fixture reaches this on its new `completion.json`; new sidecar-backed transfers
are affected too. Do not weaken the shared opener or change the test to create
checkpoint data as a workaround.

The caller now uses symlink_metadata while holding the stable ownership lock:
NotFound initializes the in-memory empty map, inspection errors fail closed,
and every present entry must still pass the existing no-follow/single-link
opener before bounded parsing. A dangling link is present, not absent. If a
present file disappears before open, the attempt refuses rather than assuming
empty state. Noncooperating writers/ancestor replacement remain outside this
cooperative lock guarantee.

Extended the existing fixture to check reacquisition after checkpoint removal,
no data-file creation during lease acquisition, directory refusal and Unix
dangling-link refusal/preservation. Existing first-attempt acquisition,
contention, reload, corrupt-file refusal and child-death checks remain.
No ownership/replay/intent barrier is removed and no unsupported operation enabled.

Required runtime acceptance:

```sh
cargo test -p sshboss-proto --lib s3::cleanup_sampling_tests::vault_checkpoint_roundtrip_and_lock_failure -- --exact --nocapture
cargo test -p sshboss-proto --test webdav_and_s3 -- --nocapture
```

## Validation

349 Python tests passed (12 skipped). Parity/report, hygiene, CI inventory
(767 Rust attributes) and whitespace checks passed. Ledger remains 78/187
verified with 119 granular capabilities / 47 gaps; no verification promotion.
No native/Rust execution of this fix is claimed. Keep failed baseline and future
fixed-run results separate.

## Chunk one completion checkpoint

Source implementation and regression coverage are complete: the HTTPS S3
integration fixture now explicitly begins with no sidecar, substitutes a
directory (all hosts) and a dangling symlink (Unix), requires zero server-side
mutating requests while those entries exist, then removes only fixture-owned
substitutions and uses the same store to reach UploadPart. This also verifies
failed adoption releases its lease rather than masking the fix by precreating
checkpoint data. Existing interrupt/resume and ambiguous-completion assertions
continue afterward.

Final local validation: 349 Python tests passed (12 skipped); parity/report,
hygiene, CI inventory and whitespace checks passed. Rust unit/integration
assertions remain uncompiled/unexecuted locally; runtime acceptance is explicitly
pending under chunk 2, not claimed from the Python suite.

## Chunk 2 acceptance infrastructure

[Runtime handoff](runtime-acceptance-5e574c1.md) now records explicit desktop
HTTPS regression gates and strict integration-test result enforcement. Local
Python suite: 350 tests passed (12 skipped). Actual fixed-branch Rust/native,
Android and external power-loss acceptance remain pending; configured gates are
not successful runs.

## Chunk 3 adoption-review prerequisite

Added a non-mutating resolution integrity/package-graph comparison tool and
five regression tests, explicitly executed in Debian CI. Full local suite:
355 passed (12 skipped). Three real baseline artifacts were found, but their
blob-storage downloads failed (EOF); no lock bytes were obtained. The policy
now records artifact/run identities, comparison command and remaining Cargo,
source/security/license and cross-platform clean-build review gates. Root lock
adoption and locked-build enforcement remain blocked, not implemented blindly.

## Chunk 4a prerequisite: validate multipart initiation authority

Tightened initiation response parsing before checkpoint adoption: expected root,
exact bucket/key and unique direct scalar fields, rejecting empty/padded IDs.
Unit cases cover changed object identity, duplicate/nested fields and wrappers.
HTTPS fixture injects a duplicate ID and asserts only initiation mutated the
server, with no sidecar adoption; a subsequent ordinary attempt still proceeds.
Ambiguous initiation can orphan a server upload; no unsafe guessed abort added.

This bounded increment does not complete 4a or 4b: GUI resume stays refused;
immutable native snapshot strategy, conditional publication, durable unknown
outcome reconciliation and queue/UI schema integration remain. Real SAF atomic
version/read/delete and durable move recovery are still absent; default-refusing
provider contracts remain unchanged. No capability ledger promotion.

Chunk-4 increment validation: 355 Python tests passed (12 skipped); parity
report, hygiene, CI inventory and whitespace checks passed. Changed Rust
assertions remain uncompiled/unexecuted locally; no runtime result is inferred.

### Conditional publication response hardening

The separate create-only/ETag-conditional multipart path used weaker completion
XML parsing than resumable uploads: first matching bucket/key, no unique-field
or ETag requirement. It now shares the strict completion validator. A new HTTPS
fixture publishes bytes then returns duplicate object identity fields, requiring
an unconfirmed error, preserved published destination and no automatic repeat
publication. The test exceeds the conditional PUT cutoff and explicitly permits
8 MiB part bodies in its bounded loopback router. This does not turn the
existing upload-ID-only cleanup journal into durable publication reconciliation.

Chunk 4 cannot be marked complete from these source increments. No production
SAF provider implements atomic version-bound reads/deletes; emulating those
with metadata or ordinary DocumentsContract deletion is explicitly unsafe.
GUI source snapshot/restart/publication reconciliation and schema/UI integration
also remain unimplemented. Native/device/server validation cannot be replaced
with Python checks. These are outstanding implementation and acceptance work,
not silently waived requirements or supported capabilities.

Conditional-path increment validation: 355 Python tests passed, 12 skipped;
parity/report, hygiene, CI inventory (768 attributes) and whitespace passed.
New Rust fixture remains uncompiled/unexecuted locally. No runtime certification.

### Chunk 4a bounded immutable capture primitive

Added engine UploadSnapshot: capped 16 MiB in-memory reader capture, zeroized
payload/scratch storage, captured-byte SHA-256 and independent read-only retry
cursors. Enforces the size limit during reading, checks cancellation and returns
no partial capture on error. Tests cover edits to the original input, independent
retry positions, exact/empty/overflow bounds, cancellation and read failure.

This is a building block, not production GUI integration or a point-in-time
filesystem snapshot. It makes no source-deletion claim. Persistence, encrypted
restart capture, publication reconciliation, queue/UI integration and larger-file
strategy remain open; SAF provider guarantees remain unavailable. Refusals stay.

Capture increment validation: 355 Python tests passed (12 skipped); parity,
hygiene, CI inventory (772 Rust attributes) and whitespace passed. New Rust
module/tests remain uncompiled/unexecuted locally, so API/runtime acceptance is
pending rather than inferred from these checks.

### Chunk 4a authenticated capture recovery codec

Extended UploadSnapshot with a bounded, versioned encrypted seal/restore codec
using SecretVault and an independently supplied canonical operation SHA-256.
Checks domain, operation binding, length and content hash after authentication;
no plaintext/unprotected/unsupported-vault fallback. Added real crypto-backed
roundtrip, different-operation, tamper/truncation, malformed-authenticated-record,
size and refusing-vault tests. Capture now reserves its capped buffer once to
avoid plaintext remnants from Vec growth reallocations.

This provides encoded recovery bytes, not durable queue recovery: atomic private
storage/ownership/generation, rollback prevention, retention/quota and publication
reconciliation remain to be implemented. GUI resume/SAF moves stay refused.

Codec increment validation: full Python suite 355 passed (12 skipped); parity,
hygiene, CI inventory (775 Rust attributes) and whitespace checks passed. Rust
codec/tests remain uncompiled/unexecuted locally. No capability promotion.

### Durable storage and operation-state integration

Added UploadOperation, combining encrypted UploadSnapshot with authenticated
on-disk state and a stable fs2 cooperative lease. Create refuses existing entries;
open performs bounded no-follow read and validates both operation/capture bindings.
State writes require atomic private replacement, file sync (platform helper) and
parent-directory sync before success. Failed writes poison the handle and expose
Unknown. Recovered Publishing is Unknown and cannot begin again; Published and
Unknown never reset to Prepared. Capture bytes remain available for inspection.

Four new Rust tests cover contention/reopen, retained capture bytes, recovered
publication intent, terminal outcome persistence, corrupt record preservation
and failed-write poisoning. Drop/reopen is simulated restart, not a power-fault
or real process-death fixture. No automatic record/lock deletion is implemented.
Queue/UI/network integration, independent durable operation identity/generation,
retention/quota and reconciliation are still pending. Root directory creation
must already be durable/trusted; malicious rollback of authenticated old records
is not solved. SAF version-bound provider work remains unavailable.

Durable-operation increment validation: 355 Python tests passed (12 skipped);
parity/report, hygiene, CI inventory (779 Rust attributes) and whitespace passed.
Changed Rust/new dependency usage remains uncompiled/unexecuted locally; no
fixed-branch native durability or power-loss acceptance is claimed.

### Engine network, quota and explicit reconciliation increment

Bound create-only binary S3 UploadTarget to operation identity and added network
publication through the durable intent barrier. Errors cannot reenable retry.
Explicit full captured-byte conditional verification moves Unknown to the distinct
DestinationVerified state, not attribution as Published. Missing/mismatching or
unverifiable results stay Unknown; empty-object reconciliation stays manual.

Added serialized aggregate final-record limits (64 records / 256 MiB), and
explicit confirmed/verified capture retirement. Retirement syncs an encrypted
tombstone before deleting capture data; tombstones block stale identity reuse.
Locks/tombstones are deliberately retained and excluded from that capture budget;
temp replacement storage is not an OS-enforced quota. No Unknown age eviction.

Three new Rust fixtures cover bound-target refusal, one-shot network publication,
lost-response reconciliation/mismatch, terminal retention/tombstone behavior,
quota and refusal to retire unresolved captures. Network fixture uses a trait
mock, not a live S3 acceptance run. Queue/UI routes, durable index/reconnection,
independent session-scope validation and cancellation-aware worker wiring remain
open. GUI upload-resume refusal remains unchanged.

Network/lifecycle increment validation: 355 Python tests passed (12 skipped);
parity, hygiene, CI inventory (782 Rust attributes) and whitespace passed. New
Rust/network fixtures remain uncompiled/unexecuted locally. No runtime acceptance
or new GUI/SAF capability is claimed.

### Internal queue worker and shared UI integration

Added CapturedUpload queue variant executing the engine publication barrier and
create-only network method. Cancellation during the future persists Unknown when
publication began; diagnostics remain attention-required. Retry decisions require
a nonbusy Prepared operation as well as normal lifecycle eligibility. Queue
snapshots expose fixed publication-state codes; shared UI renders localized
states and a specific retry refusal without interpreting unknown codes as HTML.

Added a service worker fixture for confirmed vs competitor-conflict publication,
state snapshots, capture retention and retry refusal. Client tests cover Unknown,
DestinationVerified and hostile unknown state codes; four source locales and
generated unified catalogs updated. No public enqueue/recovery/reconciliation
route added: durable target/nonce index, authenticated reconnected session scope,
recovery listing and explicit reconcile/retire UI remain unfinished. Existing GUI
resume refusal is still enforced. Clearing the queue does not delete captures.

Queue/UI increment validation: full UI suite passed (typecheck, build, Node/client
and 182 localization checks); 355 Python tests passed (12 skipped); translation,
parity, hygiene, CI inventory (783 Rust attributes) and whitespace checks passed.
Changed Rust/worker fixture remains uncompiled/unexecuted locally; passing UI
mocks are not network/native acceptance. No capability promotion.
