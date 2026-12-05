# Chunk 4: resume and safe-move foundations

Baseline 3ac8283; branch arena/e494ff0b-sshboss. This increment starts both
capability tracks. It does **not** enable GUI upload resume or SAF-to-remote moves.
Those remain deliberately refused until their full contracts are implemented.

## 4a: constrain S3 multipart completion to this attempt's verified parts

Previously the completion XML enumerated every entry in the persisted checkpoint
map, even if this attempt did not read/verify the corresponding part. A checkpoint
with extra entries could therefore contribute parts outside the current source.
Now the upload counts parts actually read and either uploaded or reused after
matching their recorded SHA-256. Before completion it requires exactly that many
confirmed parts, contiguous numbering from one, nonempty ETags and the S3
10,000-part bound. XML escaping is retained. A mismatch enters the existing
upload-error/abort policy before any CompleteMultipartUpload request. The
original remote-copy multipart path is unchanged.

Extended the existing vault-checkpoint fixture with zero/over-limit count,
missing/extra/noncontiguous part, empty ETag and escaped-ETag assertions. These
are source unit assertions, not live-server evidence. This protects internal
multipart retry; it is not source snapshot authentication, cross-process
checkpoint ownership or conditional destination publication. Existing policy
may abort/remove a checkpoint on error; this does not establish the proposed
GUI-resume promise to preserve an original checkpoint on every refusal.

## 4b: explicit conditional provider deletion boundary

Added `SafBridge::delete_uri_if_version(uri, version)` as an opt-in atomic
provider contract, with Unsupported as the default. It must never degrade to
stat/delete or ordinary delete. A valid implementation must compare/delete the
exact provider-issued version associated with copied bytes; URI, size/mtime,
user-supplied strings and a separate content hash do not supply that guarantee.
No shipped adapter overrides it and no move route invokes it yet.

The existing SAF move route fixture now asserts default refusal for empty and
plausible-but-untrusted version strings while preserving source bytes. Existing
route/queue preflight refusals remain unchanged. Before enabling a route, add
version capture tied to the read, destination verification and conditional
publication, explicit conflict/deleted/unknown-outcome results, durable recovery
and cancellation behavior. Generic PlatformError from this default is not a
complete future delete-outcome model. No move checkbox or inferred URI/provider
capability was enabled.

## Remaining implementation and acceptance

- Resume: reviewed native source snapshot strategy, durable cross-process
  checkpoint ownership, create-only destination publication, lost-response
  reconciliation and queue/UI integration under `resume-capability-contract.md`.
- Moves: actual provider atomic conditional-delete support plus token capture,
  publication verification and honest delete-outcome state machine under
  `safe-move-contract.md`. Providers without support stay refused. Directory,
  masked and overwrite extensions need separate per-leaf identity manifests.
- Run Linux/Windows Rust fixtures, a conforming S3 server and production server;
  provider extensions additionally require real physical-device provider tests.

Required initial Rust commands (not run locally: Cargo/rustc absent):

```sh
cargo test -p sshboss-proto vault_checkpoint_roundtrip_and_lock_failure -- --nocapture
cargo test -p sshboss-service granted_folder_move_upload -- --nocapture
```

Validation: 349 Python tests passed (12 skipped); parity/report, hygiene,
767-attribute CI inventory and whitespace checks passed. Rust changes remain
uncompiled/unexecuted here. No ledger promotion or new transfer capability is
claimed.

## Continuation: version-bound reads and explicit deletion outcomes

The SAF contract now includes a version-bound read returning zeroizing bytes
and an opaque zeroizing token together, with a caller-provided size bound.
Default behavior refuses before an ordinary read; implementers must enforce the
bound during capture, and may not read bytes then independently stat a token.
No Debug implementation is derived for that payload, avoiding accidental token
or source-byte disclosure through formatting. This is not a wired JNI method
or proof that Android DocumentsContract supplies atomic versioning.

Conditional deletion now returns typed Deleted, VersionMismatch, AlreadyAbsent
or Unknown outcomes. Lost replies must be Unknown, not treated as definitive
refusal; AlreadyAbsent does not prove this operation performed deletion. The
existing default still returns Unsupported and never calls ordinary delete.
Extended the route fixture to check default versioned-read refusal at zero,
small and larger bounds, preserving source bytes. No provider or move route is
enabled. Durable outcome reconciliation remains required before adoption.

The existing S3 checkpoint fixture additionally rejects zero/shifted part sets
with otherwise matching map lengths, accepts the 10,000-part boundary and
rejects a trailing unverified part. These tests remain unexecuted Rust source
assertions here, not live S3 or provider acceptance.

Continuation validation: 349 Python tests passed (12 skipped); parity/report,
hygiene, CI inventory (767 attributes) and whitespace checks passed. Cargo/rustc
remain absent, so neither the Rust interfaces nor expanded fixture assertions
are locally compiled/run. The two full capability projects remain incomplete.

## Continuation: cooperative sidecar ownership for internal S3 retry

Sidecar-backed multipart attempts now acquire a nonblocking exclusive OS lock
on the stable `<sidecar>.lock` sibling before checkpoint adoption or any remote
mutation. The file is never unlinked, because replacing/unlinking its inode
would allow independently locked owners. The existing per-store async mutex is
retained; the OS guard is held through upload, completion/error and checkpoint
cleanup and is released on guard drop/process exit. The entire map is serialized
so different target IDs cannot overwrite one another's sidecar snapshots.

Once locked, the attempt reloads the sidecar rather than trusting constructor
state. Reload uses the existing no-follow private-file opener and a 16 MiB
bound, and fails closed on unreadable/invalid/oversized persistence. Missing
sidecar means an empty map. Errors contain no upload IDs, paths or credentials.
This intentionally refuses a new attempt when a checkpoint cannot be safely
adopted instead of overwriting malformed state and orphaning remote uploads.
Existing post-write mirror-error reporting is unchanged. In-memory stores have
no external persistence to lock; vault-backed stores retain their existing
container/process ownership policy, not this sidecar lock.

Extended the existing fixture with independently constructed stores: competing
lease refusal, reload after a prior writer persists, reload after deletion,
lock release/reacquisition and malformed-file preservation. These are same-process
independent file-handle assertions; subprocess-death and Linux/Windows filesystem
acceptance remain required. This coordinates cooperating clients only: old
versions that ignore the lock and same-account directory replacement attacks
are not solved. Parent directory/path trust assumptions remain unchanged.
No GUI resume or conditional destination publication is enabled by this change.

Ownership checkpoint validation: 349 Python tests passed (12 skipped); parity,
hygiene, CI inventory and whitespace checks passed. The Rust locking path and
fixtures remain uncompiled/unexecuted locally because Cargo/rustc are absent.

## Continuation: process-death lease fixture and desktop execution gate

The existing checkpoint/lease fixture now spawns a child test process on
Linux/Windows, waits at most 60 seconds for a flushed marker after lease
acquisition, and verifies a competing store cannot acquire ownership. The parent
kills and reaps the child even on readiness failure, checks the sidecar remained
byte-identical, and requires a previously constructed store to reacquire and
reload the persisted upload ID. This tests OS process-death lock release, not
power-loss durability or remote reconciliation. The child hook exists only in
the test; no production environment-controlled behavior was added.

Added the exact fixture to both desktop named CI gates with the existing
exactly-one-test enforcement, and protected its command in the workflow
regression test. The fixture's other assertions continue to cover malformed
manifests, normal release, stale-store reload and vault lock errors. No GUI
upload resume or SAF move capability was enabled.

Process-death checkpoint validation: 349 Python tests passed (12 skipped);
parity/report, hygiene, CI inventory and whitespace checks passed. Cargo/rustc
remain unavailable; the subprocess fixture is not compiled or executed locally.
Its named desktop CI commands are configured, not reported as passing runs.

## Continuation: confirm S3 completion before clearing checkpoint

The internal resumed-multipart path previously accepted any successful HTTP
response body not containing the literal `<Error>` string. It now parses XML
with the existing XXE declaration guard, requires CompleteMultipartUploadResult,
matching decoded Bucket/Key and a nonempty ETag before clearing the checkpoint
and returning success. Malformed, missing-identity or mismatched successful
responses retain the checkpoint and report an unconfirmed destination instead
of claiming completion or issuing a new destructive cleanup based on that
ambiguous body. Existing definitive HTTP/error-response handling is unchanged.
A future resume route still needs explicit reconciliation before reusing a
possibly completed upload ID; retention alone is not safe automatic replay.

Extended the existing checkpoint fixture with valid entity-decoded identity,
wrong bucket/key, unrelated/error XML, missing/empty ETag and malformed input
assertions. Updated the mock S3 completion response to return the protocol's
Bucket/Key identity fields rather than only an ETag. No live server or new GUI
resume route is claimed. This stricter confirmation may reject nonconforming
S3-compatible servers that omit required result fields, by design.

Completion-confirmation validation: 349 Python tests passed (12 skipped);
parity/report, hygiene and whitespace passed. Rust source and integration
fixture remain uncompiled/unexecuted locally. Required additionally:
`cargo test -p sshboss-proto --test webdav_and_s3 -- --nocapture`.

## Continuation: persisted completion intent and replay refusal

Added backwards-compatible `completion_started` to internal S3 checkpoints
(default false for old records). Before sending completion, the attempt persists
true. Sidecars use strict atomic persistence for this intent, not best-effort
progress mirroring; persistence failure prevents sending completion. Vault stores
use their existing protected write. In-memory stores retain intent only for the
store lifetime and therefore do not acquire a durable restart guarantee.

Checkpoint adoption now refuses unresolved intent before size/part compatibility
handling, preventing even a changed-source retry from aborting/replacing that
upload ID automatically. Transport loss, malformed/mismatched response or an
HTTP/error completion response retains intent; only confirmed success removes
the checkpoint. This conservatively retains even definite server refusals for
manual inspection rather than guessing which failures permit replay. A crash
after intent persistence but before send is also conservatively unresolved.
This supersedes the earlier checkpoint note that HTTP/error completion cleanup
was unchanged. No object-path deletion or automatic fresh-upload fallback exists.

Extended the existing fixture with legacy decoding, protected-store intent,
sidecar reopen/refusal and strict persistence failure assertions. Legacy records
cannot retrospectively reveal an old lost completion; old clients do not honor
the new marker. These compatibility limits remain explicit. There is not yet a
reconciliation UI/algorithm that can safely clear the marker, so GUI upload
resume remains refused and pending records require inspection, not blind retry.

Intent checkpoint validation: 349 Python tests passed (12 skipped); static
checks passed. Rust code remains uncompiled/unexecuted locally; required desktop
fixture and live S3 tests must run before accepting this behavior.

## Continuation: integration replay assertions and small-PUT bypass closure

Updated the existing HTTPS S3 integration fixture to expect retained unresolved
completion rather than the obsolete automatic-abort behavior. Added a fixture
mode that actually publishes the bytes but returns unusable XML, then reopens a
sidecar store and verifies replay is refused, sidecar bytes/destination stay
unchanged and the server sees zero mutating requests (including abort).
The same assertions cover an HTTP-200 Error body with an unfinished upload.

This exposed a dispatch bypass: a shorter replacement source could choose
ordinary PUT instead of multipart and evade intent checking. Moved existing
upload ownership guards to the shared ordinary-upload entry point and checks
intent before choosing PUT versus multipart. Both small and multipart-sized
changed-source attempts must be refused with no mutation in the integration
fixture. Conditional upload/copy routes are independent explicit operations;
this is not a universal object-lock or cross-operation identity guarantee.
No new GUI resume support was enabled. The previously configured exact Rust
fixture and full integration target must run on desktop CI before acceptance.

Replay checkpoint validation: 349 Python tests passed (12 skipped); parity,
hygiene, inventory and whitespace checks passed. Rust integration and unit
assertions remain uncompiled/unexecuted locally (Cargo/rustc absent).

## Consolidated review handoff

Final local checkpoint: full UI npm test passed (typecheck/build, Node tests,
client harness and 182 localization checks); 349 Python tests passed with 12
skipped. Parity/report, hygiene, CI inventory, generated translations and
whitespace checks passed. These do not compile or execute changed Rust code.

Before accepting these source changes, execute the named desktop gate and
`cargo test -p sshboss-proto --test webdav_and_s3 -- --nocapture`, plus
`cargo test -p sshboss-service granted_folder_move_upload -- --nocapture`.
In particular validate child-process lease contention/release and actual
unconfirmed-publication replay against the HTTPS fixture. No lock adoption,
repeatable binary comparison, GUI resume enablement or production SAF provider
acceptance is included. This branch requires authorized CI; prior dispatch
attempt returned integration HTTP 403. Do not merge solely to get tests.

## PR review continuation: intent directory barrier and unambiguous response

The completion-intent sidecar now requires explicit parent-directory sync after
atomic replacement and before sending completion. The generic atomic writer
syncs file contents but does not itself promise that directory barrier. An
injected failure fixture checks that persistence reports failure while leaving
the intent-marked bytes available for conservative replay refusal. No completion
request may follow a failed barrier. This adds a durability boundary, not proof
of hardware power-loss behavior; vault-backed durability remains its backend's
contract.

Completion response fields must now each occur once and contain no child
elements; duplicate Bucket/Key/ETag or nested identity text cannot authorize
checkpoint removal. Added duplicate/conflicting/nested Bucket assertions to the
existing fixture. A conforming single-field response remains accepted.

Attempted authorized Debian manual dispatch on this PR branch again: HTTP 403
Resource not accessible by integration, no run created. No workflow guard was
changed. PR #191 still needs Rust compilation/runtime acceptance externally.

Review checkpoint: 349 Python tests passed (12 skipped); parity/report,
hygiene, inventory and whitespace checks passed. Rust remains uncompiled and
unexecuted locally; the added injected-failure assertion is source coverage,
not a reported runtime result.
