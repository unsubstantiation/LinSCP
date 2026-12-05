# Transfer safety and protocol boundaries

Design and acceptance criteria for future move extensions: [safe move contract](safe-move-contract.md). This does not enable currently refused combinations.

**SSHBoss is experimental and not ready for production transfers.** The
protocol/server combinations below have implementation and fixture coverage,
not universal interoperability guarantees. Operations can fail after remote
state changes; inspect both sides before retrying.

## Resume, staging and cancellation

See [resume safety](transfer-resume-safety.md) for the exact opt-in and trust
requirements. WebDAV/S3 verified downloads retransmit and compare the saved
prefix under a strong ETag; this relies on server enforcement and an unchanged
ETag need not identify a unique version. FTP/SFTP cannot pin a source snapshot:
resume requires explicit best-effort approval. GUI upload resume, ASCII resume,
and verified resume to Android granted folders are refused. Existing
checkpoints are not modified or deleted; a network failure may save a new one.

Queued transfers support cooperative cancellation. Interrupted FTP/FTPS
transfers invalidate their control connection and require reconnecting. Fresh
downloads use temporary staging with best-effort cleanup; cleanup can fail.
Staging and publication require a trusted destination directory and ancestors;
pathname races and same-account access remain possible.

Queued remote drops use private per-drop staging batches under the configuration
root. A failed upload keeps its staging for retry until the user clears it.
Completed and cancelled uploads attempt cleanup; cleanup diagnostics are shown
separately from the transfer outcome. Failed uploads may have changed the remote
destination, so inspect it and any remote temporary files before retrying. Clearing finished tasks retries cleanup and
keeps any row whose cleanup still fails. Once cleanup starts, retry is refused:
a partially deleted source is not a safe transfer source. A non-empty shared
batch is left alone for its other tasks. Lock and successful restore also attempt
to clear finished tasks; cleanup failures remain in the in-memory queue, without
changing the result of an already completed lock or restore. Cleanup-only rows
release their remote session; queue entries and paths remain in memory until
cleared or the process exits. Inspect the stated
path and remote destination before manually removing retained staging or retrying
an upload. Staged copies may contain sensitive plaintext. Queue state and cleanup
diagnostics are not durable: crashes or restart can leave orphan batches.
Before enqueue, a failed drop reports any batch cleanup error and suppresses
automatic conflict approval retries; it may still leave plaintext behind. A
partially filtered batch is refused rather than leaving unowned files. Do not
automatically remove unknown batches or assume cleanup is atomic. The configuration root and its
ancestors must be trusted; same-account pathname replacement is not prevented.

## Directories and moves

SFTP and WebDAV directory downloads can stage a new tree before publication;
explicitly approved merges do not replace conflicting files, but publication is
not transactional and interruption may leave files behind. WebDAV directory
copies require acknowledgement that trees are not snapshots and path changes
can redirect writes. Other directory merges are unsupported. SFTP and WebDAV
remote-to-remote directory copies use local staging and risk confirmation; they
do not merge and can leave partial trees. SFTP cannot pin source versions;
WebDAV pins individual files but a collection ETag may not cover descendants.

WebDAV file moves to a new local destination use conditional GET and DELETE;
a failed or ambiguous delete may leave a duplicate. WebDAV same-session moves
use a strong ETag and no-replace MOVE; directory ETags need not cover every
child, and a lost response may mean the move happened. Cross-server WebDAV file
moves require confirmation, use an ETag-pinned download and exclusive upload,
and are not transactional. Cross-server directory moves and S3-source moves
are unsupported. Local moves require a new destination on the same filesystem.

## Android granted-folder publication

The provider bridge checks for an existing destination before writing, but the
check and write are **not atomic**. A document created or replaced concurrently
can be overwritten even when a no-overwrite operation was requested, and a
provider that stores the bytes under a different name because the requested one
was taken still reports the name it was asked for. Avoid concurrent
writers and do not rely on no-clobber guarantees in granted folders.

Opening a granted document for writing truncates it, so the order of the two
halves of a copy decides whether a failure is recoverable: a granted copy reads
its source, and a staged download opens its stage, before the destination
document is opened. A source that was deleted, whose grant was withdrawn or
whose provider refuses the read then fails while the destination still holds the
bytes it held, instead of leaving an empty document where the copy was meant to
land. Once the destination *is* open that window cannot be closed - there is no
rollback - so a provider that refuses its own stream part way through leaves a
document holding neither the bytes it had nor the bytes it was being given, and
the folder afterwards lists an empty file with the old file's name. A refusal
names the document the provider reported, falling back to the decoded URI leaf,
so it quotes neither an opaque document id nor a percent-escaped segment: on a
provider whose ids are opaque, neither is anything the reader could find in the
folder they are looking at. Remote
session downloads, S3 version downloads, local-pane copies,
desktop drops, synchronization runs and local-to-local keep-up-to-date jobs
require explicit per-request acknowledgement when they can publish into a granted
folder. Native path drops into a granted folder are refused; use byte drops or
copy from a local pane instead. This does not make publication atomic, and other provider operations
such as editor saves are not covered by this transfer confirmation. Verified
resume remains refused until checkpointing and publication have an adequate
provider-specific safety contract.

## Uploads and overwrite

A local-to-remote file move uploads first, then checks the local source's
metadata before deleting it. A detected change or replacement leaves the source
in place and reports an incomplete move. This is best effort, not atomic:
metadata can miss changes, and the pathname can change between the check and
deletion. Use trusted directories and avoid concurrent local writers. All transfer moves involving an Android granted folder on either side are
refused before queueing, with worker guards against direct jobs. Publication-risk
consent cannot enable them. The bridge offers neither atomic version-bound source
deletion nor atomic destination publication; copy and verify before manually
deleting the source. Explicit manual delete and same-pane rename are unchanged. A remote-to-local move checks cancellation before attempting
source deletion, but cancellation during an already-started delete cannot
reverse it.

An existing destination in the default "ask" policy is no longer refused at
once and is not approved by a dialog the page answers on the queue's behalf: the
service retains the prepared jobs as one pending operation and returns its
identifier. Nothing is queued or written until the user answers for that
operation in the queue panel (overwrite, skip, cancel, or rename for local-pane
copies). The decision revalidates each destination's size/mtime/kind identity,
so a destination that changed since the conflict was reported keeps the
operation pending instead of approving whatever replaced it. An approved
overwrite also carries that identity into the queue, and the worker refuses to
run it if the destination changed again before execution. The approval stays
bound to its queued task, so retrying a failed or cancelled overwrite re-checks
the same identity rather than becoming an unbound overwrite. Pending operations
expire after 15 minutes, are dropped with their tab, and release staged drop
copies then. Directory conflicts, merge approvals, granted-folder publication
risk and FTP rename risk keep their separate confirmations.

A granted Android folder is subject to the same rule. A download whose
destination document already exists is answered with the operation identifier
and publishes nothing; the provider document is unchanged until the decision
arrives, and cancelling the operation leaves it as it was. The packaged emulator
smoke asserts exactly that - the pending identifier, the conflicted name, the
document's original bytes before and after a cancel - rather than the `409` a
refusal used to raise, which is why that case failed on run
[47524417661](https://github.com/unsubstantiation/SSHBoss/actions/runs/47524417661)
until it was moved onto the retained-decision contract.

- No-overwrite SFTP, WebDAV and S3 uploads use exclusive creation. An S3
  conditional upload is one buffered PUT up to 16 MiB and a multipart upload above
  that; it is refused above the 5 TiB S3 object maximum, and with resume or append
  requested. Queued WebDAV/S3 overwrites require a strong ETag and
  server-enforced conditions; unsupported overwrites are refused.
- FTP/FTPS uploads require explicit acceptance of a destination rename race and
  a server supporting STOU with an RFC 1123 FILE response. A competing target
  can be overwritten after the check; a failure can leave a temporary file.
  Existing destinations need separate overwrite approval. Do not use this mode
  where no-clobber guarantees are required.
- FTP/SFTP cannot safely identify an interrupted upload for deletion by
  pathname, so SSHBoss leaves it for inspection rather than deleting a file a
  different client may have replaced. The internal script engine has a
  separately acknowledged, racy SFTP staged-overwrite mode; the GUI queue does
  not offer it. No standalone CLI is shipped.
- On WebDAV servers supporting conditional lock-null resources, new uploads can
  stage under a random locked name and attempt lock-conditional cleanup. Failed
  cleanup is retried in memory, not durably; locks can expire. Servers without
  this support fall back to direct exclusive or conditional PUT. Approved
  lock-capable overwrites depend on source-lock and destination-ETag conditions
  being enforced by the server.
- S3 uploads over 16 MiB use multipart upload IDs. Abort or initiation can be
  unconfirmed, in-flight parts can survive an abort, and a lost completion reply
  can mean the object exists. Known IDs are journaled for later retries using
  file locks; recovery assumes trusted configuration storage, working OS locks
  and provider upload-ID uniqueness. A crash before recording the ID cannot be
  recovered this way. Configure a lifecycle rule for abandoned multipart uploads.

Loopback fixture tests cover selected SFTP, WebDAV, FTP/FTPS and S3 operations;
they do not certify all third-party servers. See the
[final parity review](final-parity-review.md) for evidence and remaining gaps.

Linux and Windows host regressions for changed-source detection, a stable move,
and granted-folder move refusal passed in [CI run 46131197417](https://github.com/unsubstantiation/SSHBoss/actions/runs/46131197417). They use a mock remote session and provider; they do not establish real-server or Android-device behavior.
