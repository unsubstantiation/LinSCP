# Safe move capability contract (chunk 4b)

Status: implementation-facing design, 2026-12-02, baseline `57a45d3`.
No additional move combinations are enabled by this document. See
[transfer safety](transfer-safety.md) for current limitations.

## Current route matrix

A “conditional” operation is only as strong as the server's enforcement.
Single-session server moves and staged cross-endpoint moves are distinct routes.
The service's `remote_transfer_async` and transfer enqueue guards, plus queue
execution, are authoritative; protocol support alone does not enable every UI
route. New destinations are required; mask/overwrite approvals do not bypass
move refusals.

| Route | Current boundary |
| --- | --- |
| Native local to native local | New destination, same filesystem; not a cross-filesystem copy/delete promise |
| Native local file to remote | Upload then best-effort local source identity check before deletion; metadata and pathname races remain; FTP destination rename risks require approval |
| Remote file to native local | Guarded protocol-specific download/delete; WebDAV uses conditional GET/DELETE; cancellation checked before delete, not reversible during it |
| Same-session WebDAV move | Strong ETag, no-replace MOVE; directory needs risk approval because collection validators need not cover descendants |
| Same-session other remote file move | Protocol-specific staged route; do not infer native atomic rename from same-session UI selection |
| Cross-session remote file move | Explicit cross-move approval and protocol-specific source deletion guarantees; not an atomic distributed move |
| Cross-server or non-WebDAV directory move | Refused by remote-transfer route |
| Remote directory via local/remote transfer route | Refused |
| S3-source staged move | Unsupported; copy support does not authorize deletion |
| Granted-folder source to remote | Refused: bridge has no conditional source deletion |
| Native-path drop into a grant / other SAF move combinations | All transfer moves with a granted source or destination refuse at API and worker boundaries; copies retain existing risk consent |
| Move with overwrite or file mask | Refused; no implicit merge or filter-then-recursive-delete |

## Required state and outcome model for extensions

This is a proposed model, not a claim that the current queue durably records it.

`planned -> copying -> destination verified -> delete authorized -> deleting -> moved`

At every point, failure/cancellation can leave a partial or complete destination.
Verification is necessary but does not authorize deletion of a subsequently
changed source. Deletion requires current identity/version evidence for exactly
the copied source. If the backend cannot provide that evidence, retain the
source and finish as a copy/incomplete move. Never substitute a fresh read of a
replacement pathname as permission to delete it.

| Outcome | What the UI must say | Retry policy |
| --- | --- | --- |
| Refused before writes | Unsupported/unsafe operation; no transfer started | Change operation, not automatic approval |
| Copy failed or cancelled | Source retained; destination/stage may be partial | Inspect/conditionally clean only owned artifacts |
| Destination verified, source retained | Copy completed, move incomplete; name both endpoints | Revalidate source identity before a separate deletion; do not recopy blindly |
| Delete failed definitively | Destination verified; source deletion failed | Retry only against original identity/version |
| Delete/publication response lost | Outcome unknown; source/destination need inspection | No blind retry or “rolled back” claim |
| Source deletion confirmed | Move completed under stated guarantees | Do not reissue delete |

Cancellation before delete authorization retains the source. Once deletion has
started it may complete despite cancellation; never promise restoration. A
restart must not infer permission to delete from the presence of a destination.
If durable restartable moves are introduced, persist authenticated intent and
ownership without credentials, then revalidate all identities on recovery.

## First candidate: SAF source to remote — blocked on provider capability

The current bridge does not supply conditional deletion. Therefore this chunk
retains the refusal and recommends copy, inspect, then manual deletion. No
combination of size/mtime/re-read hashing alone closes the replacement race
between validation and provider deletion.

Implementation requires a reviewed provider capability to delete exactly the
copied document version (or another equivalent stable-identity guarantee).
Providers lacking it must continue refusing automatic moves. Add an explicit
capability/result interface rather than deriving safety from URI shape or
Android version. Require no-replace/conditional destination publication and
verified destination content before authorizing source deletion. Never use
recursive cleanup to remove a partially selected provider tree.

Directory and masked moves are independent later projects: create a manifest
of selected leaf identities, exclude traversal/symlink surprises, verify each
published leaf and delete only its matching source. Parent removal is allowed
only if empty and still the intended directory. A successful subset must not
cause deletion of unselected or unverified siblings.

## Required failure tests before enabling any extension

- Reject absent capabilities before writes; route-level tests assert no upload
  or delete calls, not just an error string.
- Source replacement, same-size/same-mtime edits and provider document-ID reuse
  between copy and delete must retain the changed source.
- Destination conflict, corrupt/truncated publication, expired validators and
  ignored conditions must never authorize deletion.
- Cancel at each state, including immediately before and during delete; assert
  honest outcome and retained-source behavior where deletion has not started.
- Inject definitive delete failures and lost responses separately. Do not
  conflate “source still exists” with “nothing happened.”
- Crash/reopen after publication and around source deletion; do not replay a
  destructive action without durable identity and outcome reconciliation.
- For directories, modify children during traversal and leave unselected files;
  no recursive source deletion on a partial success.
- Repeat with real SAF providers/physical devices and production servers after
  mock route tests; record versions and limitations. Test native Linux/Windows
  route regressions independently from provider behavior.

Do not implement a generic copy-then-delete fallback to satisfy the UI's move
request. Unsupported safe deletion is a capability boundary, not a retryable
network error.

## Chunk 5 implementation status

All transfer moves involving granted folders now refuse, including local-pane
native/grant and grant/grant moves and remote downloads into grants. API refusal
precedes publication consent and source lookup; workers independently refuse
bypassed jobs before transfer or deletion. The GUI explains the copy/verify/manual
delete alternative, and emulator scenarios now assert refusal and retention.
Copies and explicit manual operations are unchanged. The versioned provider trait
still defaults to Unsupported: Android DocumentsContract.deleteDocument cannot
atomically compare an immutable version and delete. No provider capability is
enabled, and no stat/hash-then-delete substitute is accepted.

New Rust retention regressions are authored but not executed locally (no Rust
toolchain); changed emulator scenarios also require a new device run. Historical
successful copy-then-delete scenarios are not evidence for the restricted routes.
