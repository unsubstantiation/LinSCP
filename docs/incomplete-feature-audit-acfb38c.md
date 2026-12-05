# Incomplete-feature audit after PR #192

Baseline: `acfb38cb24223a89fa5289f13f738d0315136242`.
Branch: `arena/2d5de61e-sshboss`. Audit date: 2026-12-02.

This source-led refresh supersedes the ordering in the
[5e574c1 audit](incomplete-feature-audit-5e574c1.md). It distinguishes missing
implementation, unexecuted acceptance and optional scope. It is a bounded audit,
not an exhaustive security or parity certification.

Its chunks 1–7 have since been merged as `3300b352`; that merge did not compile,
and the repair is `e8bfe7b`. The current statement of what is still incomplete -
including what the merge demonstrated about branch verification - is the
[e8bfe7b audit](incomplete-feature-audit-e8bfe7b.md). This document remains the
chunk-by-chunk record and the source of its own evidence claims.

## Landed prerequisites — do not relist as missing

PR #192 fixed first-use S3 sidecar adoption; added strict multipart initiation
and completion validation, exact/nonempty HTTPS desktop gates, resolution review
tooling, bounded immutable upload capture, authenticated capture codec and durable
operation state/ownership, create-only network publication, explicit conditional
reconciliation, cooperative capture quotas/retirement markers, internal queue
execution/cancellation and localized publication-state UI. Tests and contracts
are not public feature enablement: GUI upload resume and SAF moves stay refused.
Capture is capped at 16 MiB and identifies captured bytes, not a point-in-time
filesystem snapshot or permission to delete the original source.

## Ordered development chunks

| Chunk | Priority/type | Remaining work and completion criteria |
| --- | --- | --- |
| **1. Enforce session binding** | P1 safety prerequisite | UploadOperation currently checks S3 scheme and target digest, not whether the supplied session actually matches target.session_scope. Add a default-refusing RemoteSession scope API; implement it from S3 configuration; require equality before publication and read-only reconciliation. Wrong/missing scope must cause zero protocol requests or state writes. Do not expose a public resume route. |
| **2. Recovery index and user workflows** | P2 implementation | Durable canonical target/nonce index, bounded authenticated recovery listing, trusted session reconnection, explicit reconcile/retire endpoints and UI, off-executor vault/storage work and cancellation tests. Existing internal worker/state display is not missing; it is not reachable through a public resume route. Preserve Unknown and terminal outcomes, retirement markers and independent identity validation. Account for tombstone/lock retention, transient space and empty-file reconciliation; current quota covers final capture records only. |
| **3. Runtime/native/device acceptance** | P1 evidence, parallel | Execute exact fixed-commit unit/HTTPS/full suites, internal worker and negative scope fixtures, Linux/Windows native tests, signed APK and same-artifact Android checks. Add actual process-death and durability-fault execution for the new operation store; drop/reopen mocks are insufficient. Physical SAF, supported real servers and separate isolated power-loss acceptance remain. Do not weaken security gates or merge merely to obtain CI. |
| **4. Reviewed dependency lock adoption** | P2 build implementation/evidence | Download authentic per-platform resolution artifacts, validate provenance and compare graphs; review sources/licenses/security/MSRV with Cargo; reconcile and commit a genuine workspace lock, enforce locked direct/Tauri builds, then compare clean unsigned payloads with pinned tools. Capture/comparison tools alone do not provide reproducibility. |
| **5. Provider-safe moves** | P2 capability | Real atomic version-bound SAF reads/deletes, durable destination/source identity and unknown-delete reconciliation, cancellation and physical-provider acceptance. Existing default-refusing contracts do not implement provider guarantees. No stat/hash/delete emulation. Directory/masked variants need separate per-leaf ownership and recovery. |
| **6. Interactive conflicts** | P2 queue/UI | Ask refused at this baseline rather than retaining a pending decision. **On this branch it retains one** (see the chunk 6 section below): operation-scoped decision state, cancellation, polling/UI and execution-time identity revalidation, with overlap/self-copy/no-overwrite guards kept. Unexecuted — no toolchain here and the workflows do not build branch heads. |
| **7. Optional scope and interoperability** | Product/evidence | Threat models and lifecycle policies for viewer/tunnel combinations, credentials, GSSAPI/Android Kerberos and temporary S3-token persistence; production-server/proxy/AD/file-manager/upgrade/device acceptance and independent review. No plaintext or argv-password shortcuts. |

Recursive SCP wire streams, retired standalone CLI/.NET/PowerShell, additional
languages and multi-user deployment remain product choices, not approved backlog.
No capability-ledger promotion is implied by this schedule.

## Baseline CI observation

At inspection all following runs targeted exactly acfb38c and were in progress.
They have since completed **successfully**, and that is the baseline only:

- Debian run `47295427830`: "Linux checks & unit tests" success, "Debian package
  (.deb)" success.
- Windows run `47295427770`: Windows (MSVC) success.
- Android run `47295427697`: signed release APK success, "Signed release APK on a
  user-build image" success, unsigned diagnostic skipped - still not a device
  verdict.
- Backup portability `47295427714`: export (Linux, Windows) and import (Windows,
  Linux) legs success.
- X2Go KDrive run `47295427705`: "Ubuntu KDrive over SSH" success.

These runs execute acfb38c, not this branch. They establish that the baseline
compiles and its suites pass, so a later failure on this branch is attributable
to the changes here; they are not evidence that this branch's new Rust compiles,
and they include no device, provider or durability-fault execution of the new
code. A dispatch of `debian-build.yml` against `arena/2d5de61e-sshboss` was tried
again and still returns HTTP 403 "Resource not accessible by integration", so no
workflow can be started for this branch; the workflows trigger on pushes to
`master` or manual dispatch only, so a pull request would not run them either.

Local Cargo/rustc are absent. Older baseline results are historical, not execution
of this branch. Existing GUI/Python checks are bounded source/mock evidence.

**The merge proved that limit.** Runs `47331718528` (Debian), `47331718171`
(portability), `47331718186` (Windows) and `47331718349` (Android) executed the
merge commit `3300b352` and failed; only the X2Go run passed. The Debian
annotations name six errors in the service library (a lost `#[derive(Clone)]`
that made `self.clone()` clone the reference, an unqualified `ProtocolScheme`, a
move out of `PendingConflictJob` while its names were borrowed) and 119 in its
test target, 190 uses of `insert_remote_tab` and 263 of `MockSession` among
them. Those 539 lines of test support - the mocks, their imports and
`insert_remote_tab` - had been deleted by chunk five's test rewrite, which
replaced the old safety test and everything up to the next test with one new
case. The repair commit restores that block without the obsolete test, moves the
derive back, qualifies the type, owns the conflicted names and initialises
`QueueState.expected_destinations`. It is again uncompiled here: the annotations
describe one compiler run, not a fixed build, and only a new run can confirm it.

## Chunk one implementation

Starting from the concrete missing check in UploadOperation::check_target, not
another generic parser hardening increment. S3 already derives a SHA-256 scope
from TLS mode, lowercased host, port, resolved region, path style and access-key
identifier for its checkpoint/cleanup ownership. Reuse that identity without
exposing raw keys, passwords or session tokens. Secret rotation retaining the
same access-key ID is not a new account identity; TLS trust/server authentication
and server-side authorization remain necessary. A digest is not an authorization
token or proof of immutable remote state. Other protocols default to no scope.

Validation and implementation results will be recorded below after execution.

### Chunk one checkpoint

Implemented RemoteSession::captured_upload_scope with default None and an S3
implementation reusing the existing endpoint/account hash (no checkpoint hash
format migration). UploadOperation::check_target now enforces equality before
persisting publication intent, initiating exclusive upload, requesting an ETag
or conditionally verifying destination content. Mock sessions opt in explicitly.

Added a negative engine fixture: absent/different scope with both Prepared and
Unknown records requires zero upload/ETag requests, unchanged in-memory state
and byte-identical encrypted record. Existing positive publish/reconcile fixtures
now supply matching scope. Added S3 configuration tests covering endpoint,
account, TLS, port, resolved region and addressing style changes, plus hostname
case normalization; HTTPS endpoint-isolation fixture checks differing live scope
digests without exposing an access-key identifier.

Local validation: 355 Python tests passed (12 skipped); parity/report, hygiene,
CI inventory (785 Rust attributes) and whitespace checks passed. Verification
ledger remains 78/187, with 119 granular capabilities / 47 capability gaps. No
runtime promotion. Rust changes/new fixtures remain uncompiled/unexecuted locally
because Cargo/rustc are absent. No new CI run or public capability is claimed.
At a later annotation check the baseline jobs listed above still reported no
failure annotations; absence of annotations is not a passing result.

## Chunk 2 recovery workflow implementation

Added upload_recovery, a separate authenticated target/nonce index with a stable
index lease. Creation writes and directory-syncs target metadata before creating
the capture; it never replaces an existing or retired identity. Discovery scans
at most 1024 directory entries and 64 target/capture records with bounded 16 KiB
no-follow reads, authenticates the target domain and recomputes filename identity.
Corrupt/unsafe/missing target indexes are errors, not empty success or permission
to recreate a capture. Target-only interrupted creations remain inspectable but
cannot be adopted without their capture. Recovery checks the live session scope
before reopening an operation. No stored credentials or automatic reconnect.

Added explicit async service endpoints:

- POST /api/uploads/recovery/list: requires an unlocked vault and connected,
  scope-providing S3 session; returns only that scope's destination/state/actions.
- POST /api/uploads/recovery/reconcile: requires identity and confirm=true;
  conditional read-only comparison, bounded to 60 seconds. Unknown cannot reset
  to Prepared; timeout/failure is not success.
- POST /api/uploads/recovery/retire: requires identity and confirm=true; only
  terminal confirmed/verified captures can retire. Authenticated tombstone and
  capture deletion barriers precede removal of the small target index entry.
  Stable lock/tombstone identities remain nonreusable.

Vault/filesystem work runs on blocking workers. An owned configuration-activity
permit survives abandonment of the requesting future; acquisition is nonblocking
to avoid a nested-read deadlock behind an exclusive writer. Existing config and
vault gates remain. No operation publishes through these recovery endpoints.

The shared GUI now has an explicit Inspect retained uploads control, inert
bounded rendering of destination/state and confirmed reconcile/retire actions.
Unknown cannot offer retire even if a malformed reply says otherwise. Unknown
state codes/prototype names do not become prose or HTML. All new text is localized
in the four supported languages. Existing manual verified tab reconnection is
used; the recovery feature does not implement a second reconnect mechanism.

New fixtures cover persisted target/nonce discovery, interrupted index creation,
corrupt/misnamed/missing indexes, scope-bound reopening, service filtering and
confirmation, Unknown retention, authenticated retirement/index cleanup and
hostile GUI destinations/states. GUI tests also require no action on listing or
declined confirmation. Source implementation is not runtime/native acceptance.

Still not enabled: public upload-resume/capture-creation route. Production capture
producers must use indexed creation and durable trusted root initialization;
legacy captures lacking an index require manual inspection, never guessed target
adoption. Orphan-target cleanup, failed-retirement residual cleanup and long-term
lock/tombstone compaction require explicit quiesced administrative policy. Empty
capture reconciliation remains manual. No rollback-resistance or OS disk-quota
claim is added. These limitations must remain visible before broader enablement.

### Baseline CI update (not this branch)

Runs 47295427830 (Debian), 47295427770 (Windows), 47295427697 (Android),
47295427714 (backup) and 47295427705 (X2Go) now report completed/success for
acfb38c. This supersedes the earlier in-progress observation only. It is not
execution of this branch's session-scope or recovery-workflow changes and does
not independently establish every physical-device/power-loss requirement.

### Chunk 2 validation checkpoint

Full shared UI suite passed (typecheck/build, Node/client and 182 localization
checks), including explicit-action/inert-rendering recovery cases. Full Python
suite: 355 passed, 12 skipped. The first Python run caught a dynamically built
recovery URL that the endpoint checker could not verify; changed to explicit
literal routes and reran the full suite successfully. Parity, hygiene, shared
frontend routing, translations, CI inventory and whitespace checks passed.
Added discovery quota/scan-limit fixtures alongside the recovery tests. Rust
changes remain uncompiled/unexecuted locally; the passing baseline CI runs above
must not be relabeled as execution of this new source. Chunk 3 runtime acceptance
is required before claiming these recovery workflows production-validated.

## Chunk 3 runtime-acceptance preparation

[Runtime execution record](runtime-acceptance-acfb38c.md) separates completed
baseline native/desktop/Android results from this changed branch. Added real
child-process kill/reacquisition coverage at Prepared, Publishing, Published and
Unknown operation-store boundaries, plus an injected directory-barrier failure
asserting zero network publication and nonretryable Unknown recovery. Added exact,
nonempty Linux/Windows acceptance gates and workflow regression coverage for the
new store, scope/index, recovery endpoints and internal queue fixtures. These are
new source fixtures, not yet execution evidence or power-loss proof.

Chunk-3 local results: 356 Python tests passed (12 skipped); static checks passed
(795 Rust attributes). Pushed source checkpoint 7c3beea, then attempted Debian,
Windows and Android workflow dispatches against arena/2d5de61e-sshboss. All returned
HTTP 403 Resource not accessible by integration; no run created. No local Rust
or native/device/power-fault execution is available. **Chunk 3 remains blocked
on authorized runtime execution**, with details in the linked acceptance record.
No merge, signing/trigger guard relaxation or capability promotion performed.

## Chunk 4 dependency-lock adoption attempt

Inventoried four real acfb38c resolution artifacts (Linux suites/packaging,
Windows, Android host) on successful jobs. Fresh Linux-suite download again
failed at blob storage with EOF; other artifact identities are recorded in the
reproducible-build policy, not claimed downloaded. Local Cargo/rustc are absent.
No lock bytes obtained, source/license/security review performed, root lock
adopted or --locked enforcement enabled. Chunk 4's adoption remains blocked.

Extended the existing review tool with bounded ordinary input checks, canonical
registry checksums/full Git pins, credential-bearing source refusal and dependency
reference consistency. It rejects relabeling the same input directory, reports
lock-byte/tool-version equality separately from package-graph equality, and emits
per-platform source-review inventories explicitly marked adoption_approved=false.
Seven new Python tests cover malformed sources/checksums/pins, dependency edges,
review inventories, credentials, alias inputs, lock/tool differences and bounds.
These checks cannot substitute for Cargo or an actual license/security audit.

Chunk-4 preparation validation: 363 Python tests passed (12 skipped); parity,
hygiene, CI inventory (795 Rust attributes) and whitespace checks passed. No
real dependency resolution or build/reproducibility result is inferred. The
existing Debian step already executes the expanded resolution-review suite.

## Chunk 5 provider-safe move audit

Closed destructive transfer bypasses rather than enabling a capability the
Android provider cannot implement. Local-pane SAF/native, native/SAF and SAF/SAF
moves and remote downloads into SAF now refuse at API and worker boundaries;
the existing SAF upload move refusal remains. Publication-risk consent does
not authorize deletion. Copies remain available, while explicit manual deletes
and same-pane renames are unchanged. GUI refusal explains copy/verify/manual
delete, and emulator expectations now require source retention and no publication.

Authored Rust regressions cover local file/tree route refusal, remote protocol
refusal with/without consent, and directly enqueued worker jobs. They have not
run: cargo/rustc remain unavailable, branch Actions dispatch remains blocked,
and no new provider/device run has been obtained. DocumentsContract's ordinary
delete cannot atomically compare an immutable version and delete; the versioned
provider trait still defaults to Unsupported. Real provider-safe moves and device
acceptance remain blocked, not implemented by stat/hash followed by delete.

Validation: `npm test --prefix ui` passed (159 module tests, client suite, 182
localization checks); full Python discovery passed 363 tests with 12 skipped.
Parity inventory, repository hygiene, CI test inventory (796 Rust attributes),
and diff whitespace checks passed. These static/host checks do not execute Rust
or establish provider guarantees. The initial Python run caught stale generated
inventory links and missing explicit DocumentsProvider gap wording; both were
corrected before the passing rerun.

## Chunk 6 interactive conflict decisions

Ask mode no longer refuses a transfer because a destination exists, and no longer
relies on the page asking before the queue is involved. The transfer endpoints
retain the prepared jobs as one pending operation (`POST /api/transfer/upload|download`
answers `202` with `pending_conflict_operation`), and `POST
/api/transfer/conflict-decision` applies exactly one decision to that operation:
`overwrite`, `skip`, `cancel`, or `rename` for local-pane copies. The decision is
operation-scoped, so an approval can never authorize a different request.

Cancellation queues nothing, releases the operation and its staged drop copies;
pending operations also expire after 15 minutes, are dropped when their tab
closes, and are superseded by a direct `overwrite` retry of the same names. The
queue panel polls `/api/transfers` (which now lists `pending_conflicts` with the
conflicted names and whether rename applies) and renders the decision buttons
instead of a synchronous prompt. The queue tab caption counts the decisions
waiting for an answer while another dock tab is selected, and "Cancel all"
abandons pending decisions as well as queued work.

Execution-time identity revalidation is enforced on both sides of the queue.
Each conflicted destination's `size:mtime:kind` identity is captured when the
conflict is reported and compared again at decision time; a change keeps the
operation pending with the refreshed identity and answers `409` with the new
versions, never an approval of the new file. An approved overwrite carries that
identity into the queue, and the worker re-reads it before the local copy/move,
remote download or remote upload runs, failing the task if anything changed. The
binding lives as long as the task, so retrying a failed or cancelled overwrite
re-checks the same identity instead of turning into an unbound overwrite, and it
is dropped only when the finished task is cleared. A direct `overwrite` retry
that supersedes a pending operation also releases that operation's staged drop
copies, as cancelling or letting it expire does. Overlap, self-copy and
no-overwrite guards are unchanged and are re-run at decision time, and
directory/mask conflicts still need their own merge answer. Chunk 5 remains in
force: granted-folder transfers still refuse moves on both sides, and
provider-safe moves are not enabled by any of this.

Authored Rust regressions cover retention with no queue entry, polling, skip,
cancel, overwrite, unknown/expired operations, refreshed identities after a
changed destination, and the worker refusing an approved overwrite whose
destination changed while paused. Existing service tests that asserted `409` for
file conflicts now assert the `202` pending flow. These have not run: cargo/rustc
remain unavailable, branch Actions dispatch remains blocked, and no device or
provider run exists. GUI coverage was added to the shared client suite for
pending-conflict rendering, the decision request and the absence of a
synchronous prompt for a retained decision.

Validation: `npm test --prefix ui` passed (module, client and 182 localization
checks, including the pending-decision client checks for rendering, the
operation-scoped decision request, the absence of a synchronous prompt, the tab
caption count and "Cancel all" abandoning retained decisions); full Python
discovery passed 363 tests with 12 skipped after regenerating the parity
inventory for the changed page line anchors; repository hygiene, shared-frontend
routing, CI test inventory (798 Rust attributes) and diff whitespace checks
passed. No Rust was compiled or executed here, and no new device, provider or
CI run was obtained.

## Chunk 7 threat models and lifecycle policies

Authored [threat models and lifecycle policies](threat-model-and-lifecycle-policies.md)
for the four areas the chunk names: viewer/tunnel combinations, stored
credentials and the vault, GSSAPI/Android Kerberos, and temporary S3 session
tokens. Each area now records its assets, the actors it reasons about, the trust
boundaries, a threat table mapping every threat to the control that exists in the
named module and to the residual risk that is accepted on purpose, and a
lifecycle policy covering creation, use, expiry, revocation, persistence,
retention, rotation, deletion, backup and incident response.

The analysis is grounded in source review of `sshboss-proto` (tunnel relays,
`direct-tcpip`, SOCKS5h relay password and 128-client cap, unauthenticated
viewer forward with idle lease, S3 token header), `sshboss-platform`
(Argon2id/AES-256-GCM vault envelope, Android Keystore double wrap, private
atomic file writes, `dlopen`/SSPI GSSAPI) and `sshboss-service` (credential
redaction, S3 token save/export refusals, backup password policy, tab-close
disposal of relays and sessions). It restates no capability as verified: every
claim is labelled source, host test, fixture or not established, and the
delegated-credential brief stays the record for Kerberos review.

Chunk 7 stays **open** in the ways the chunk itself describes. Production-KDC,
Active Directory, cross-realm and encryption-type acceptance; real Android
viewer apps, share-sheet providers and physical devices; production servers,
proxies and non-library file managers for the tunnel/viewer combinations; live
STS-token acceptance including expiry and revocation after a queued transfer has
started; and independent security review of credential handling, delegation and
log redaction are all still missing evidence, and no capability-ledger entry was
promoted. The analysis also records two product-level gaps a reviewer will ask
about: there is no master-key rotation path (only a re-wrap of the same key), and
no idle auto-lock for the vault.

Validation: documentation-only change; `npm test --prefix ui` and the Python
discovery are rerun to confirm no generated inventory or translation drift.
