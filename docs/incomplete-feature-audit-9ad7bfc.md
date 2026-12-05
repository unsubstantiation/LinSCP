# What is still incomplete at `9ad7bfc` (the merge of PR #194)

**Baseline:** master `9ad7bfce13702eaed0a3678a56219566bb3a7407`, the merge of PR #194.
**Written:** 2026-12-04. Every statement below is a read of this tree or of the
parity ledger at this commit. No Rust was compiled in this workspace (there is no
toolchain here). What the merge's own `master` runs had produced by the time of
writing is recorded in §0.

This audit does not restate the ledger. It answers one question the ledger's
47 gaps do not answer on their own: **which of these need code, which need a
decision, and which need evidence nothing in this repository can produce?** The
machine-readable basis is `docs/upstream-parity.json` (119 capabilities: 72
verified, 45 partial, 2 missing), `docs/linux-feature-inventory.md` and
`docs/feature-development-chunks.md`. Where a row's own wording was stale or
wrong, that is recorded in §6 rather than inherited.

## 0. What the merge's own runs showed

Five runs started at `9ad7bfce`. Two are green; the three that build the product
are not, and between them they never produced an artifact:

| Run | Job | Result | What it ran |
|-----|-----|--------|-------------|
| `47387899187` | X2Go KDrive integration | success | `cargo test -p sshboss-proto --test live_x2go` against a real KDrive fixture: the proto **library**, not its `cfg(test)` module |
| `47387898950` | Cross-OS backup portability | success on all four legs | `cargo test -p sshboss-engine --lib` and `-p sshboss-service --lib` on Linux and Windows, so both lib test targets type-check on both |
| `47387898894` | Windows (MSVC) | **failure** | step 11 fails; steps 12–19 are skipped |
| `47387899011` | Linux checks & unit tests | **failure** | step 12 fails; steps 13–17 are skipped |
| `47387899011` | Debian package (.deb) | **failure** | step 8 (`dpkg-buildpackage` → `debian/rules` → `cargo test --workspace --all-targets`) fails; steps 9–16 and 19–21 are skipped |
| `47387898747` | Signed Android release APK | **failure** | step 10 (per-crate `cargo test`) fails; steps 11–25 are skipped |

So the fourteen commits merged by #194 do compile — the service and engine lib test
targets build on both platforms — but five of their cases fail, and the `.deb`, the
portable Windows build and the signed APK are never produced. The skipped steps
also include the Windows symlink probe and the Android emulator smoke, which are
the only evidence a Windows runner and a device can give those rows.

### 0.1 The five failures, and what each one is

Only the packaging job runs the whole workspace suite; it reports `288 passed; 5
failed` in the `sshboss-service` lib target. The five, by cause:

| Case | Assertion | Cause |
|------|-----------|-------|
| `retained_upload_routes_filter_scope_require_confirmation_and_preserve_unknown` | 400 where 200 is expected (`lib.rs:26874`) | `upload_recovery_async` requires a connected S3 tab whose `captured_upload_scope()` is `Some`; `MockSession` implemented only the trait's required methods, so it took the trait default `None` (`crates/sshboss-proto/src/lib.rs:338`) and the handler correctly refused |
| `retained_upload_retirement_keeps_tombstone_but_frees_capture_and_index` | 400 where 200 is expected | the same missing scope |
| `captured_upload_queue_reports_publication_and_refuses_unknown_retry` | `retryable` true where false is expected | no route is involved, but publication checks the live scope too, so the operation stayed `Prepared` and the row was honestly retryable — the same missing scope seen from the queue |
| `queue_priority_reorders_queued_tasks_and_refuses_the_rest` | 0 queued where 3 are expected | the case was wrong: `QueuedTransferTask::as_json` renders statuses capitalised (`queue.rs:658`) and the case filtered on `"queued"` |
| `saved_s3_session_token_round_trips_and_clears_explicitly` | stored token `None` where `Some("sts-token-value")` is expected | a product defect: `handle_save_session` says in its own comment that an absent token keeps the stored one, but it parses the body with `site_name = None`, so nothing carries the stored value in and the re-save wipes it |

Three are one fixture defect, one is a wrong assertion in a case added this
session, and one is a real bug in the S3 session-token save that #194 merged.
The filtered steps each reported a single failure because they invoke named cases
one at a time and stop at the first: Windows step 11 and the Debian unit job's
step 12 both name the retained-upload cases.

### 0.2 The red is older than #194, and all five are fixed on this branch

At `3300b352`, the commit master carried before the merge, the Debian job did not
compile the service crate at all: 54 `E0425` and 54 `E0433` (plus two each of
`E0405` and `E0422`) across nine cargo invocations — `cannot find function
insert_remote_tab`, `cannot find type MockSession`, `cannot find type ProtoError`
(run `47331718528`, job `145036762195`). Those cases had never run. `e8bfe7b`,
merged by #194, repaired the compile; this runtime set is what was behind it. The
merge moved master from "does not build" to "builds, five cases fail" — not from
green to red.

**Fixed on this branch, awaiting a run:** `MockSession` carries a `captured_scope`
with a setter and overrides `captured_upload_scope`, and all three cases that
publish through it set the fixture scope; the priority case reads the capitalised
status; and `handle_save_session` carries the stored token over when the body
omits the field. A run is the only thing that can confirm any of it, which is the
general problem this audit keeps returning to.

## 1. Development backlog — code that does not exist or is knowingly limited

Ordered by what a user would notice first. Each row names what ships now, what is
missing, where it lives, and what it would take.

| # | Item | What ships now | What is missing | Size |
|---|------|----------------|-----------------|------|
| 1 | **Resumable recursive delete** (`gui.remote-delete`) | A tree delete walks children itself and reports each failure by name; the error says the rest of the directory was not attempted and that re-running continues (`delete_remote_tree`, `queue.rs:2996`; the local pane's `/api/local/delete` got the same by-name reporter this session) | The walk is a request, not a queue entry: a dropped connection ends the pass and a large tree needs the user to restart it. No retry, no unvisited-remainder data | Medium — a `QueueJob` variant, worker arm, retry policy and a progress shape |
| 2 | **Upload resume for SFTP/FTP** (`transfer.filepart-resume`) | Downloads stage to `.filepart` and resume; WebDAV/S3 resume conditionally; SFTP/FTP resume is best-effort with explicit per-transfer approval. GUI upload resume is refused outright (`lib.rs:12538`) | Guarded SFTP/FTP **upload** resume: a staged publication requires a fresh copy, because size/mtime cannot pin an atomic source snapshot | Large — the contract in `docs/resume-capability-contract.md` requires an owned stage/checkpoint, immutable source/part identity, concurrent ownership and conditional publication before any protocol is enabled |
| 3 | **Snapshot-safe resume for granted folders** (`platform.android-saf-*`) | Verified resume refuses granted folders (`VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS`); append too | Any resume over SAF, and any move into or out of a granted folder (`GRANTED_FOLDER_MOVE_UNSUPPORTED`, `lib.rs:12562`) — the provider has no atomic rename to build on | Large — provider-safe move needs a documented capability contract, not a retry loop; `docs/safe-move-contract.md` is the gate |
| 4 | **Editing an existing remote file outside WebDAV/S3** | The editor opens any text file and saves new names anywhere; over an existing file it saves only on WebDAV/S3, where a strong ETag is enforced | On SFTP/SCP/FTP a save over an existing file is refused with 409 `UNSAFE_REMOTE_REPLACE_UNSUPPORTED` (`lib.rs:5037`), so the only route is Save As | Large if attempted: needs a staged temp + conditional rename and a conflict rule that is honest about SFTP's weaker guarantee. The ledger records the refusal as the design (`editing.remote-editor` is *verified*), so this is a decision first (§2.4) |
| 5 | **Incoming share: no delivery report** (`platform.android-share`) | A real `ACTION_SEND` stages its URIs, and the next `/api/shell/pending` publishes them into the pending-shell manifest and acknowledges them (`crates/sshboss-tauri/src/lib.rs:109`) | Nothing tells the user a share arrived, and an abandoned `ACTION_SEND_MULTIPLE` is indistinguishable from a completed one: a share is a grant, not a delivery. Multi-document shares and the share-sheet resolver cannot be built from a shell at all | Medium — an acknowledgment/intake report the page renders, plus an emulator-visible multi-file path |
| 6 | **Failed drop recovery** (`gui.native-path-drop`) | A drop that cannot be handed to the page now warns instead of vanishing | Whether a failed drop should be recoverable — through the pending-shell manifest (which loses the pane the user aimed at) or by a retry — is undecided, and the hand-off is neither transactional nor exactly-once | Medium after the decision; the decision is §2.2 |
| 7 | **GSSAPI key exchange and jump-host GSSAPI** (`security.gssapi-and-tunnels`) | `gssapi-with-mic` user authentication behind a feature flag, with an isolated KDC fixture | KEX is hardcoded unavailable: `is_gssapi_kex_supported()` returns `false` (`crates/sshboss-proto/src/gssapi.rs:21`), and jump-host GSSAPI has no path. Delegation has no independent security review | Large — RFC 4462 KEX in the transport plus a review; the current answer is a clean refusal, not a bug |
| 8 | **More locales** (`locale.translations`) | Four catalogs (`de`, `en`, `es`, `fr`) with a two-form API (`public tn(singular, plural, count)`, `ui/src/i18n/catalog.ts:71`) | No other language, and the two-form API cannot express CLDR's `few`/`many` categories. Note: for the four shipped languages the shape is *correct* — the limit only bites when a Polish, Russian or Arabic catalog is added | Small per one/other language, medium for a plural-category locale |
| 9 | **Real PTY end to end** (`platform.terminal-and-console`) | The screen model, the key path and the polling are each covered; a real shell has never driven the rendered screen | One PTY's own output arriving in the rendered screen. Mosh adds a standing limitation: it refuses jump tunnels and TCP proxies (`crates/sshboss-engine/src/url_and_raw.rs:1493`) | Small test-shaped, except that a PTY case needs a host that can allocate one |
| 10 | **Windows symlink creation** (`gui.local-symlink`) | Creation is proven on Unix; validation and the granted-folder refusal run everywhere | A Windows run that either creates the link or produces the privilege explanation. The suite cannot grant itself the privilege, so this needs a developer-mode runner | Small, but needs a runner the project does not have |

## 2. Decisions that block work

Nothing in this list is a coding task yet; each is a call that decides whether
code follows.

1. **Viewer-forward trust boundary (`R5`).** Closing the tab now ends established
   streams and the relay holds at most 64 of them, so the exposure is bounded to
   "while the forward is open". Any same-user process can still drive it during
   that window. Accept it explicitly (the threat model already says external
   viewers are for trusted local environments), or build a viewer-specific
   authenticated channel — which needs independent review.
2. **Failed-drop recovery model.** Pending-shell manifest versus retry versus
   reporting only. The manifest route loses the pane the user aimed at; a retry
   needs a retry identity the drop does not currently carry.
3. **Recursive SCP (`scp.curl-file-transfer`).** Deferred pending demonstrated
   product need plus a design for untrusted records, containment, no-overwrite,
   symlinks, bounds, cancellation and partial-tree cleanup. Nothing should be
   written until "do we need it" is answered.
4. **Editing existing remote files on SFTP/FTP.** Accept "Save As only", or
   commit to a staged conditional save with an honestly weaker guarantee.
5. **`Cargo.lock` policy.** The repository commits no `Cargo.lock`, so CI
   resolves fresh versions on every run. Pinning is a reproducibility decision
   with a supply-chain edge, not a chore.
6. **Same-user exposure of the local vault session.** Where the vault key lives
   and who can read it is a threat-model decision that the code already reflects;
   it is listed here because it keeps being mistaken for a bug.

## 3. Evidence-only gaps — nothing in this repository can close them

These are the majority of the 40 partial rows, and they are *not* development
work. Grouped by what is missing:

- **Live third-party servers.** Every protocol row's remaining gap is a real
  server rather than a loopback fixture: `transfer.ascii-automatic`,
  `transfer.filepart-resume`, `transfer.resume-modes`, `sync.one-way`,
  `sessions.proxy-settings`, `security.proxy-isolation`, `gui.server-monitor`
  (recorded `proc`/`nvidia-smi`/`df` text only), `editing.non-utf8-encodings`.
- **Physical Android devices and third-party providers.**
  `platform.android-saf-editing`, `platform.android-saf-local-copy-move`,
  `platform.android-saf-session-transfers`, `platform.android-saf-synchronization`,
  `sessions.password-at-rest`, `backup.full-export-import`, `transfer.presets`.
- **A real desktop session.** `desktop.scheme-handlers`, `desktop.wayland-session`,
  `platform.make-linux`, `platform.debian-package` (menus, compositor, DPI,
  clipboard, default-handler selection).
- **Rows that are structural, not fixable.** `platform.make-linux` and
  `platform.cmake-linux` are Linux-only by nature, so the ledger's
  "every platform it ships on" rule can never be met; `platform.conversion-completeness`
  is a repository-text guard, so Android evidence is a category error;
  `platform.debian-package` cannot test migration yet: the project published its
  first release, `v2026-12-3`, on 2026-12-02, and it ships no `.deb`, so there is
  no older package to migrate from.
- **Thin Android evidence.** 22 verified rows cite the page (`gui`) and nothing
  else on Android; 23 rows have that shape in total, including one partial. The
  service suite does run in that job, but on its Linux host, which the ledger
  already refuses to count as Android evidence (`service` is listed not runnable
  there). The device evidence is the emulator smoke, which is step 25.
- **No toolchain in this workspace.** Every "has not run" note about a Rust case
  written here has the same cause. The repository's own runners do run the full
  per-crate suites on `master`, so a case written here runs one merge later — which
  is the cost the missing pull-request gate imposes, not a property of the case.

## 4. Deliberate scope exclusions — not gaps

Two capabilities are `missing`, and each is a decision already made:

| Row | Why it is out of scope |
|-----|------------------------|
| `desktop.launcher-prefix` | The GUI embeds its engine, so there is no separate core to locate beside the running binary |
| `platform.prefix-lookup` | The same reason: no `PREFIX/bin/sshboss` core to find |

`transfer.curl-progress` has left this list too. The line upstream drew in a
terminal now lives in the one terminal this product has: `transferStatusLine`
reads the rows the transfer queue already renders, and `TerminalWindow` shows it
in a strip beside the canvas — a sibling element, not painted cells, because text
injected into the emulated grid would overwrite what the remote shell owns. Six
node cases cover the reading and were run in this workspace. The page's poll was
added afterwards (PR #196) with three page cases; what is still missing is a run
on Windows and Android and one rendered line on a host.

The four automation interfaces have left this list and are now `partial`:
`docs/automation-channel.md` describes an authenticated loopback channel the
window publishes while it runs (`REQUEST <token> <base64 envelope>`, carrying the
envelopes the page itself sends), `dispatch_automation` refuses any path outside
`/api/`, any method but GET/POST, and any envelope over 1 MiB, and `automation/`
holds the PowerShell and .NET clients. What those rows lack is evidence, not
code: no wrapper has been executed, because this workspace has neither `pwsh` nor
`dotnet`, so none of the four claims a suite.

Eight suites can never produce evidence: `live-curl`, `live-dav`, `live-s3`,
`live-scp`, `live-sftp`, `live-tunnel`, `script` and `unit` are flagged not
runnable on all three platforms (they need a `sshboss` binary this repository does
not build, or have no build target). Eight partial rows still name one of them —
correctly, as a pointer to the case that *would* cover the row if the suite
returned. Those rows need replacement cases, not patience.

Two more suite keys were dead in a quieter way: `CASE_SOURCES` mapped `powershell`
and `dotnet` to `automation/test_psmodule.py` and `automation/test_dotnet.py`, and
neither file has ever been in this tree. No platform listed them as unrunnable,
so the registry implied both could run, and because no row cited either key
nothing failed. Both keys are dropped and
`tools/tests/test_parity_inventory.py` now fails if a key ever names a file that is
not in the tree, so the registry can no longer promise a harness the tree does not
have. The wrappers themselves are unchanged: nothing in this tree compiles or runs
them, and the four automation rows say so in their gaps.

## 5. What would move this the most

1. **A `pull_request` compile gate.** Today no workflow runs on a pull request —
   `tools/tests/test_workflow_triggers.py` pins every workflow to
   `{push: [master], workflow_dispatch}` and forbids `pull_request`. Those fourteen
   commits were compiled for the first time *after* they reached `master`, and
   three of the five runs that did it failed. The safe shape is a separate
   workflow with `permissions: contents: read`, no secrets and no artifact
   publishing, and the existing assertion narrowed to the workflows that carry
   signing material. This is the single highest-value change in the repository
   and it is a policy decision, not a coding task.
2. **Item 1 of §1 (resumable delete).** Smallest development item on the list
   that a user meets in normal use.
3. **Item 5 of §1 (share delivery report).** Small, self-contained, and it turns
   "a share is a grant" into something the user can see.
4. **A decision on §2.1 and §2.4**, which between them unblock the two largest
   rows without writing any code.
5. **Replacing the eight dead-suite pointers** with runnable cases, which is what
   converts "partial" rows into closable ones.

## 6. Documentation defects found at this baseline

Wrong statements, not missing features, with what happened to each:

- **Fixed — `platform.android-saf-local-copy-move` and `-session-transfers`** said
  the move regressions "await execution on this branch". That branch merged at
  `9ad7bfce`. Both rows now say what has run (the service suite on Linux and
  Windows) and what has not (the emulator scenarios, behind a red suite).
- **Fixed — the mosh limitation was in the page and the code but not in the
  ledger.** `platform.terminal-and-console` now records that mosh needs direct UDP
  reachability and refuses SSH jump tunnels and TCP proxies
  (`crates/sshboss-engine/src/url_and_raw.rs`; the page states it at
  `source/gui/web/index.html:1430`).
- **Fixed — `incomplete-features-needing-development.md`** headed itself "after PR
  #192". Two merges landed since; it now opens on this audit and keeps that
  baseline as history.
- **Fixed — `feature-development-chunks.md`** said `/api/queue/priority` had
  "nothing behind the route". That was wrong: `Queue::prioritize` implements
  top/bottom/up/down, and the wording now cites the case that drives it.
- **Fixed — three documents said the repository publishes no releases.**
  `platform.debian-package`'s row, `feature-development-chunks.md` and
  `feature-development-triage.md` all rested on that; the repository published
  `v2026-12-3` ("First Release") on 2026-12-02, carrying an APK, `sshboss-gui` and
  `sshboss-gui.exe`, and no `.deb`. The row's gap survives - there is still no
  older package - but its reason is now the one that holds.
- **Closed — two suite keys named files that did not exist.** `CASE_SOURCES`
  mapped `powershell` and `dotnet` to `automation/test_psmodule.py` and
  `automation/test_dotnet.py`; neither was in this tree, and because no row cited
  them nothing failed. Both keys are dropped, and a case in
  `tools/tests/test_parity_inventory.py` now fails when a key names a file that
  is not in the tree. The wrappers now have a harness -
  `tools/windows_automation_smoke.ps1` runs both in the Windows job - which has
  not run yet.
- **Open — `transfer.presets`** cites `live-dav`, which is not runnable on any
  platform. Allowed for a partial row, but it should say so in place rather than
  leave a reader to check the registry.

## Summary

**`master` does not produce its artifacts.** Five service cases fail, from four
causes: a mock session that cannot answer `captured_upload_scope()` (three
cases), one wrong status comparison in a case added this session, and a re-save
that drops a stored S3 session token. Behind them the `.deb`, the portable
Windows build and the signed APK are never built, and the Windows symlink probe
and the Android emulator smoke never run. The red is older than PR #194, which
turned a compile failure into this runtime one; all five are fixed on this branch
and await a run.

Of 119 tracked capabilities, **no capability is missing-but-wanted**: the two
remaining `missing` rows are deliberate exclusions, and the four automation
interfaces are now built behind a local automation channel (§4) that has never
been run. The development work that remains is ten items (§1), and the three a user meets first are resumable recursive delete
(medium), SFTP/FTP upload resume and provider-safe moves (both large). The six
decisions in §2 gate the rest. Everything else on the 47-gap list is evidence
this repository cannot generate — real servers, physical devices, a toolchain — or
a suite that no longer exists.

The most valuable change is not on that list at all: without a pull-request
compile gate the next fourteen commits can merge unbuilt exactly as these did, and
the evidence that they built at all arrives afterwards, from runs nobody had to
pass to merge them.
