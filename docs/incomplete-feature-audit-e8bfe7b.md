# Incomplete-feature audit — `e8bfe7b`

Branch `arena/3ef3bdbe-sshboss`, on top of merged `3300b352`. This audit answers
one question: what is still incomplete and what development would close it. It
inherits the row-level detail of the
[development inventory](incomplete-features-needing-development.md), the
[chunk plan](incomplete-feature-development-chunks.md) and the
[2026-12-02 review](incomplete-feature-review-2026-12-02.md); it does not
re-certify them. Where those documents describe a baseline, the ID cited here is
theirs.

Row states were re-derived against `master` in
[audit-reconciliation-3300b352.md](audit-reconciliation-3300b352.md); rows 1
and 2 are closed there, and rows 3-13 inherit the caveats recorded in that
file. Audit rows that came from the 2026-12-02 review describe that review's
baseline `c01fc508`, not this tree.

Method: the parity ledger (`python3 tools/check_upstream_parity.py
--list-gaps`, 187 entries, 78 verified, 119 granular capabilities, 47 gaps),
the audit and chunk documents, and a read of the source at this commit. No cargo
or rustc exists in this workspace, no workflow has run against this branch, and
no device, provider or production server is reachable from it. Where a row can
be settled from `master` instead, the revision is named and
[selective-import-recovery-verification.md](selective-import-recovery-verification.md)
records the method: workflow-run and job conclusions are retrievable, job logs
are not.

## 1. What the merge demonstrated, and why it heads the list

The merged chunks 1–7 did not compile. Runs `47331718528` (Debian),
`47331718171` (portability), `47331718186` (Windows) and `47331718349`
(Android) failed at `3300b352`; only X2Go passed. The annotations name a lost
`#[derive(Clone)]`, an unqualified `ProtocolScheme`, a borrow-then-move in the
conflict handler, an uninitialised `QueueState` field and 539 deleted lines of
test support. `e8bfe7b` repairs all five and is itself uncompiled.

That is not a feature gap, it is the gap that hides the others:

- every workflow triggers on `push` to `master` only, plus `workflow_dispatch`
  (`.github/workflows/*.yml`). There is no `pull_request` trigger, so a branch
  gets no compiler run at all;
- dispatch is refused to this workspace's token (403), and the eleven dispatch
  runs this repository has ever recorded are all Android builds of `master`;
  none has targeted a branch. In practice the first execution of branch code is
  the merge commit;
- as a result, "delivered" in the chunk documents means *source present*, and
  several rows that read as implemented had never been compiled.

**Development needed:** a `pull_request` trigger on the two cheap jobs (Debian
"Linux checks & unit tests", Windows build) so a branch reports compile status
before merge. Acceptance: a deliberately broken branch PR fails, and a green PR
is what a merge relies on. Do not weaken any step to achieve it.

## 2. Missing by scope decision, not by backlog

Seven ledger rows are `missing` because the interface they describe is outside
this GUI-only distribution: `automation.command-interpreter`,
`automation.dotnet`, `automation.literal-gui-command`, `automation.powershell`,
`desktop.launcher-prefix`, `platform.prefix-lookup`, `transfer.curl-progress`.
Their own notes say the cases that covered them need a retired CLI or a
`UnitTest.cpp` target this repository does not build. These are decisions, not
work; only an explicit product approval should put them back on a schedule.

## 3. Incomplete capability, highest consequence first

Each row states what a user cannot do today, not merely what is untested.
Priorities are scheduling proposals.

| # | Item | State | What is missing | Development needed |
| --- | --- | --- | --- | --- |
| 1 | S3 directory marker creation (`R1`) | **Closed on master** | Nothing: `s3.rs:2104` publishes the trailing-slash marker with `If-None-Match: *` and maps `409`/`412` to a conflict, so the preflight is no longer the only defence. PR #183 `6077dff`. | None. The residual limit is inherent: a conditional cannot exclude the distinct slashless key or prefix children. |
| 2 | Android/legacy selective-import recovery (`R2`) | **Closed on master** | Nothing in the import path: PR #184 journals and reserves every staged key/TLS/public/label path, #189 widened the crash matrix, and master CI compiled and ran both suites at `ac42a989`. The row in the review describes its own baseline `c01fc508`. | None here. The sibling gap that remains is the **legacy session-save** path, which still writes key material outside any journal (see [verification §6](selective-import-recovery-verification.md)). |
| 3 | Viewer and tunnel combinations (`R5`) | Partly fixed, decision open | Separate-port tunneled SPICE is refused and X11/Waypipe jump forwarding is unsupported (unchanged). The viewer forward was unauthenticated *and open-ended*: a relayed stream survived the tab. Streams are now aborted when the relay closes, so the exposure lasts only while the forward is open, and the relay holds at most 64 streams, so one local process cannot consume the connection's channels. What remains is the trust boundary itself: any local process can drive the viewer's forward while it is up. | Decide the supported matrix and either accept same-user exposure explicitly or build a viewer-specific authenticated channel; an independent review of the local boundary is still the gate. |
| 4 | GSSAPI coverage (`R6`) | Confirmed limitation | GSSAPI key exchange is unsupported, Android has no provider, destination Kerberos settings do not enable jump-host delegation. | Optional protocol work requiring threat-model approval; the isolated-KDC path that does run covers login and opt-in delegation only. |
| 5 | Temporary S3 session tokens (`R7`) | **Decided and implemented** | Nothing: a saved S3 site keeps the token in the vault-sealed session store, the page only learns `has_s3_session_token`, an empty value clears it, and export still refuses it because the interchange format has no field. | None. Expiry is unchanged by design: a stored token that expires fails authentication until it is replaced. |
| 6 | Provider-safe moves on granted folders (`R4`) | Refused on this branch | Chunk 5 makes every provider-involved move refuse (400 at the API and worker), preserving sources; no capability replaces it. | Design copy/verify/delete with version-bound SAF reads and deletes, unknown-delete reconciliation and partial-result UX. Do not emulate it with unconditional deletion. |
| 7 | Resume guarantees (`R3`) | Confirmed limitation | FTP/SFTP resume is best-effort: size/mtime checks cannot pin an atomic source snapshot, and guarded uploads cannot resume at all; versioned resume is unavailable for Android granted folders. | Split the guarantee per protocol/mode, keep the fail-closed guards, and make "best effort, can corrupt under concurrent change" explicit in the approval the transfer already asks for. |
| 8 | Recursive remote delete | Partial, narrowed twice | Per-item failures are already first-class (`remote_delete_reports_partial_failures_and_rejects_unsafe_listing_names`), and the tree walk now names the step and path that failed and says that a retry continues where it stopped (`delete_remote_tree`). Both local panes now answer with the same `deleted`/`failed`-by-name shape through one reporter (`local_delete_reports_each_failure_by_name`), where they used to join every error into a single sentence. What is still missing is a queued resume: a dropped connection ends the pass, so a very large tree needs the user to restart it. | Give the delete a queue entry with retry, or report the unvisited remainder as data rather than prose. |
| 9 | Server monitor parsing | Fixture-only | Every cited case reads recorded `/proc`, `lscpu`, `df`, `nvidia-smi`, `amd-smi` or `rocm-smi` text, never a machine's own output through an authenticated exec channel. | One real-host run per platform; a parser bug here reports plausible wrong numbers rather than failing. |
| 10 | Multi-select local transfer into a folder | **Present** | Nothing: both panes carry a selection set, `transfer()` sends every selected name in one request with one overwrite decision, and the drop path already stages many sources into a single queue entry. The many-sources existence list has no call site because the batch is expressed as one job with many names, not as many jobs. | None. |
| 11 | Windows symlink creation and edit round trip | Evidence gap, narrowed | Symlink creation is still proven only on `cfg(unix)`, by design: `local_symlink_creation_links_leaves` says the privilege cannot be granted from the test. The Windows workflow does now run (`144426177110` at `ac42a989`) and executes the Windows-only cases such as `sync_preview_refuses_windows_case_aliases_before_deletion`; the three encoding cases remain `cfg(unix)` because their editor double is a shell command. | A Windows runner with symlink privilege (or developer mode) plus a non-shell editor double, then execution. |
| 12 | Build reproducibility (`R10`) | Unchanged | No `Cargo.lock` in the tree; native dependency resolution can differ between builds. | Adopt a reviewed workspace lock (chunk 4's comparison tooling exists), then build with `--locked` and compare clean payloads. |
| 13 | Upload-recovery and staging reporting | Source, unexecuted | The retained-upload routes, the stage-material report and the coordinator-less drop case are new in chunks 2–3; none has run. | The runtime acceptance runs listed in `runtime-acceptance-acfb38c.md`; until then the routes are reviewed source only. |

## 4. Evidence that is blocked, not missing

These change no code unless a run finds a defect: physical Android SAF
providers and device lifecycle; third-party and production protocol servers;
real SOCKS5/HTTP CONNECT proxies; production and cross-realm Kerberos; Debian
upgrade/removal on a real system; X2Go against a real server and other client
platforms; RDP/VNC/SPICE/X11 interoperability; multi-file Android shares (no
shell can build an `ACTION_SEND_MULTIPLE` ClipData); the Android unsigned
diagnostic job (skipped in the runs read for this audit, so no device verdict
exists); and the
independent reviews of IPC isolation and GSSAPI delegation.

Chunks 3, 4 and 7 of the audit schedule are exactly this class: 3 needs CI
artifact and device execution, 4 needs authentic per-platform resolution
artifacts, 7 needs production-environment and independent-review evidence.

## 5. Suggested order

1. `pull_request` compile gate (item §1) — without it every later claim is
   unverified until merge.
2. Confirm `e8bfe7b` compiles, by the first branch-triggered or master run.
3. R1 marker contract and R7 token decision: both bounded, both
   security-relevant.
4. Legacy session-save material journaling: the importer is covered (see
   [verification](selective-import-recovery-verification.md)); saving a site
   with a key file on a file-based vault is not.
5. R5 viewer/tunnel review, then R4/R3 design work, which are the largest.
6. Server-monitor real-host evidence and the Windows symlink/encoding runs,
   which are cheap and raise confidence in shipped behaviour.
7. `Cargo.lock` adoption once chunk 4's provenance work is accepted.

## 6. Limits of this audit

Read source plus the ledger; nothing was compiled, executed or measured here.
Priorities are proposals. The `missing` rows are scope decisions and must not be
scheduled without approval. "Source present" in §3 means the code exists at
`e8bfe7b` and is uncompiled, with the exception of chunk 7, which is
documentation only.
