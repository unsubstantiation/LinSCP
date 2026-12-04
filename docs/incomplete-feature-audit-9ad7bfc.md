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
verified, 40 partial, 7 missing), `docs/linux-feature-inventory.md` and
`docs/feature-development-chunks.md`. Where a row's own wording was stale or
wrong, that is recorded in §6 rather than inherited.

## 0. What the merge's `master` runs have already proved

Five runs started at `9ad7bfce`. Two finished green before this audit was
written, and between them they compile more than they look like:

| Run | Job | What it actually compiles |
|-----|-----|---------------------------|
| `47387899187` | X2Go KDrive over SSH — success | `cargo test -p linscp-proto --test live_x2go`: the `linscp-proto` **library** (not its `cfg(test)` module), against a real KDrive fixture |
| `47387898894` | Windows (MSVC) — **failure** | compiles the whole workspace and runs the named cases; fails at step 11, see §0.1 |
| `47387899011` | Debian build — **failure** | compiles every crate and runs the full `linscp-service` suite with `--skip live_`; the one failure is the same case, on Linux |
| `47387898950` | Cross-OS backup portability — success on all four legs | `cargo test -p linscp-engine --lib …` and `cargo test -p linscp-service --lib …`: the engine and **service lib test targets**, so every `#[test]` in `linscp-service` type-checks, on Linux and Windows |

So the fourteen merged commits are no longer unbuilt: the service crate's test
target compiles, which is what the new rename, delete, priority and mock cases
live in, and the proto library compiles, which is where the relay changes are.

`47387898747` Android was still in progress; it runs the same service suite on a
Linux host, so it is expected to fail the same case by the same reasoning, and its
result was not in when this was written. Those are the ones that run the suites end to end —
`cargo test -p linscp-service -- --test-threads=1 --skip live_` runs the whole
service suite on the Debian job and again on the Android job's Linux host, and
`cargo test -p linscp-proto` compiles and runs the proto `cfg(test)` module the
KDrive integration test does not reach. Until they finish, the relay's own two
cases and the full service suite have compiled only in the sense above.

### 0.1 `master` is red, and the cause is diagnosed

Both build jobs failed at `9ad7bfce`, on the same case and for the same reason:
the Debian job (`47387899011`, "Linux checks & unit tests") and the Windows job
(`47387898894`) each report
`tests::retained_upload_routes_filter_scope_require_confirmation_and_preserve_unknown`
as the only failure in the filtered `cargo test -p linscp-service` invocation.
Two platforms failing identically is what makes the fixture, not the platform,
the suspect. On Windows the failure also takes eight steps with it: step 11
fails and steps 12–19 are skipped — the workspace unit tests, the Python harness
suite, the Windows symlink probe, the Tauri build, three smoke tests and the
artifact upload.

The failing case is `tests::retained_upload_routes_filter_scope_require_confirmation_and_preserve_unknown`,
which panics at `crates/linscp-service/src/lib.rs:26874` on
`assert_eq!(empty.status, 200)` with `400`. The cause is in the fixture, not in
the handler: `upload_recovery_async` (`lib.rs:1928`) requires a connected S3 tab
whose `captured_upload_scope()` is `Some`, and the crate's `MockSession`
implements only the trait's required methods, so `captured_upload_scope()` falls
back to its default `None` (`crates/linscp-proto/src/lib.rs:338`). The handler
correctly refuses with 400 and the case asserts 200. All three cases in that step
build targets with `session_scope: sha256_hex(b"fixture session scope")` and none
of them can set that scope on the session.

**The red predates PR #194 in a different form.** At `3300b352` the Debian job
failed to *compile* the service crate — nine cargo invocations with `E0425:
cannot find function insert_remote_tab`, `E0433: cannot find type MockSession`,
`E0425: cannot find type ProtoError` (run `47331718528`, job `145036762195`) — so
these cases had never run, and could not. `e8bfe7b`, merged by #194, repaired that
compile; this runtime failure is what was hiding behind it. That is worth stating
plainly: the merge improved master from "does not build" to "builds, and one case
fails", not from green to red.

**One consequence worth naming:** because step 11 fails, the Windows step that
reports whether the runner can create a symbolic link never runs. The
`gui.local-symlink` row says that probe "has not run yet" without saying why; this
is why. A single red case keeps another row's evidence unreachable.

**Fixed on this branch, not yet verified by a run.** `MockSession` now carries a
`captured_scope` with a setter and overrides `captured_upload_scope`, and the two
route cases that need it set the same scope their fixture records were captured
under. That is the whole of the red: the queue case in the same step never touches
the route and was already green. The next `master` run is what proves it, which is
the general problem this audit keeps returning to. Until it lands, retained upload
recovery has no passing evidence on any platform — the one feature here whose
implementation exists, whose routes exist, and whose cases could not reach them.

## 1. Development backlog — code that does not exist or is knowingly limited

Ordered by what a user would notice first. Each row names what ships now, what is
missing, where it lives, and what it would take.

| # | Item | What ships now | What is missing | Size |
|---|------|----------------|-----------------|------|
| 1 | **Resumable recursive delete** (`gui.remote-delete`) | A tree delete walks children itself and reports each failure by name; the error says the rest of the directory was not attempted and that re-running continues (`delete_remote_tree`, `queue.rs:2996`; `delete_remote_local` parity added this session) | The walk is a request, not a queue entry: a dropped connection ends the pass and a large tree needs the user to restart it. No retry, no unvisited-remainder data | Medium — a `QueueJob` variant, worker arm, retry policy and a progress shape |
| 2 | **Upload resume for SFTP/FTP** (`transfer.filepart-resume`) | Downloads stage to `.filepart` and resume; WebDAV/S3 resume conditionally; SFTP/FTP resume is best-effort with explicit per-transfer approval. GUI upload resume is refused outright (`lib.rs:12529`) | Guarded SFTP/FTP **upload** resume: a staged publication requires a fresh copy, because size/mtime cannot pin an atomic source snapshot | Large — the contract in `docs/resume-capability-contract.md` requires an owned stage/checkpoint, immutable source/part identity, concurrent ownership and conditional publication before any protocol is enabled |
| 3 | **Snapshot-safe resume for granted folders** (`platform.android-saf-*`) | Verified resume refuses granted folders (`VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS`); append too | Any resume over SAF, and any move into or out of a granted folder (`GRANTED_FOLDER_MOVE_UNSUPPORTED`, `lib.rs:12553`) — the provider has no atomic rename to build on | Large — provider-safe move needs a documented capability contract, not a retry loop; `docs/safe-move-contract.md` is the gate |
| 4 | **Editing an existing remote file outside WebDAV/S3** | The editor opens any text file and saves new names anywhere; over an existing file it saves only on WebDAV/S3, where a strong ETag is enforced | On SFTP/SCP/FTP a save over an existing file is refused with 409 `UNSAFE_REMOTE_REPLACE_UNSUPPORTED` (`lib.rs:5037`), so the only route is Save As | Large if attempted: needs a staged temp + conditional rename and a conflict rule that is honest about SFTP's weaker guarantee. The ledger records the refusal as the design (`editing.remote-editor` is *verified*), so this is a decision first (§2.4) |
| 5 | **Incoming share: no delivery report** (`platform.android-share`) | A real `ACTION_SEND` stages its URIs, and the next `/api/shell/pending` publishes them into the pending-shell manifest and acknowledges them (`crates/linscp-tauri/src/lib.rs:109`) | Nothing tells the user a share arrived, and an abandoned `ACTION_SEND_MULTIPLE` is indistinguishable from a completed one: a share is a grant, not a delivery. Multi-document shares and the share-sheet resolver cannot be built from a shell at all | Medium — an acknowledgment/intake report the page renders, plus an emulator-visible multi-file path |
| 6 | **Failed drop recovery** (`gui.native-path-drop`) | A drop that cannot be handed to the page now warns instead of vanishing | Whether a failed drop should be recoverable — through the pending-shell manifest (which loses the pane the user aimed at) or by a retry — is undecided, and the hand-off is neither transactional nor exactly-once | Medium after the decision; the decision is §2.2 |
| 7 | **GSSAPI key exchange and jump-host GSSAPI** (`security.gssapi-and-tunnels`) | `gssapi-with-mic` user authentication behind a feature flag, with an isolated KDC fixture | KEX is hardcoded unavailable: `is_gssapi_kex_supported()` returns `false` (`crates/linscp-proto/src/gssapi.rs:21`), and jump-host GSSAPI has no path. Delegation has no independent security review | Large — RFC 4462 KEX in the transport plus a review; the current answer is a clean refusal, not a bug |
| 8 | **More locales** (`locale.translations`) | Four catalogs (`de`, `en`, `es`, `fr`) with a two-form API (`public tn(singular, plural, count)`, `ui/src/i18n/catalog.ts:71`) | No other language, and the two-form API cannot express CLDR's `few`/`many` categories. Note: for the four shipped languages the shape is *correct* — the limit only bites when a Polish, Russian or Arabic catalog is added | Small per one/other language, medium for a plural-category locale |
| 9 | **Real PTY end to end** (`platform.terminal-and-console`) | The screen model, the key path and the polling are each covered; a real shell has never driven the rendered screen | One PTY's own output arriving in the rendered screen. Mosh adds a standing limitation: it refuses jump tunnels and TCP proxies (`crates/linscp-engine/src/url_and_raw.rs:1493`) | Small test-shaped, except that a PTY case needs a host that can allocate one |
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
  `platform.debian-package` cannot test migration because the project publishes
  no releases to migrate from.
- **Thin Android evidence.** 23 verified rows cite only the page (`gui`) on
  Android, because the Android job does not run the service suite.
- **No toolchain in this workspace.** Every "has not run" note about a Rust case
  written here has the same cause. The repository's own runners do run the full
  per-crate suites on `master`, so a case written here runs one merge later — which
  is the cost the missing pull-request gate imposes, not a property of the case.

## 4. Deliberate scope exclusions — not gaps

Seven capabilities are `missing` and every one of them is a decision already
made, not work owed:

| Row | Why it is out of scope |
|-----|------------------------|
| `transfer.curl-progress` | GUI-only distribution; there is no CLI to render a terminal percentage line |
| `automation.command-interpreter`, `automation.literal-gui-command`, `automation.dotnet`, `automation.powershell` | The upstream scripting interfaces are not part of this product |
| `desktop.launcher-prefix`, `platform.prefix-lookup` | No separate core to find under a prefix |

Eight suites can never produce evidence: `live-curl`, `live-dav`, `live-s3`,
`live-scp`, `live-sftp`, `live-tunnel`, `script` and `unit` are flagged not
runnable on all three platforms (they need a `linscp` binary this repository does
not build, or have no build target). Eight partial rows still name one of them —
correctly, as a pointer to the case that *would* cover the row if the suite
returned. Those rows need replacement cases, not patience.

## 5. What would move this the most

1. **A `pull_request` compile gate.** Today no workflow runs on a pull request —
   `tools/tests/test_workflow_triggers.py` pins every workflow to
   `{push: [master], workflow_dispatch}` and forbids `pull_request`. Those fourteen
   commits were compiled for the first time *after* they reached `master`, and two
   of the five runs that did it were still unfinished hours later. The safe shape is a separate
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

These are wrong statements, not missing features. They matter because the ledger
is what future work is planned from.

- **`platform.android-saf-local-copy-move` and `-session-transfers`** still say
  the regressions "await execution on this branch". That branch merged at
  `9ad7bfc`; "this branch" no longer refers to anything.
- **`transfer.presets`** cites `live-dav`, which is not runnable on any platform.
  Allowed for a partial row, but the row should say so in place rather than leave
  a reader to check the registry.
- **The mosh limitation is in the page and the code but not in the ledger.** The
  page says mosh needs direct UDP and cannot traverse jump tunnels or TCP proxies
  (`source/gui/web/index.html:1430`), the engine refuses exactly that
  (`url_and_raw.rs:1493`), and no capability row records the limitation. A 2,000-line
  transport with a standing connectivity restriction should be a ledger fact.
- **`incomplete-features-needing-development.md`** still heads itself "after PR
  #192". Two merges have landed since; its "current baseline" is historical.
- **The queue reorder control** was described as having "nothing behind the route
  table". That was wrong — `Queue::prioritize` implements top/bottom/up/down — and
  it now has a service case (`queue_priority_reorders_queued_tasks_and_refuses_the_rest`).
  Corrected in `docs/feature-development-chunks.md` along with the citation.

## Summary

**`master` is red.** One case fails on both Linux and Windows because the service
crate's `MockSession` cannot answer `captured_upload_scope()`, and eight downstream
Windows steps are skipped behind it. The cause and the fix are in §0.1; the red
is older than PR #194, which turned a compile failure into this runtime one.

Of 119 tracked capabilities, **no capability is missing-but-wanted**: every
`missing` row is a deliberate exclusion. The development work that remains is
concentrated in ten items (§1), and only the first three are both large and
user-facing (resumable delete, upload resume, provider moves). Four decisions
(§2) unblock the rest. Everything else on the 47-gap list is evidence this
repository cannot generate — real servers, physical devices, a toolchain — or a
suite that no longer exists.

The most valuable change is not on that list at all: without a pull-request
compile gate, the next fourteen commits can merge unbuilt exactly as these did —
and the evidence that they built at all arrives only afterwards, from runs nobody
had to pass to merge them.
