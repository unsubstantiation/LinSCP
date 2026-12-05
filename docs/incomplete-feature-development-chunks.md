# Development chunks for the incomplete-feature audit

Baseline: `656179b70c88cbeff897a6a18ef27bf20adbeaf2` (PR #171, which merged the
audit and the two test fixes that had made master red on four platforms). The
audit this plan implements is
[incomplete features needing development](incomplete-features-needing-development.md);
its section numbers are cited below so a chunk can be read against the evidence
that produced it.

These chunks are numbered from 1 and are **not** the thirteen chunks in
[feature-development chunks](feature-development-chunks.md). That document
planned the work from the `fe75acd` baseline and its sequence is complete; this
one plans what the `c2b47ce` audit found, which is a different set: less missing
evidence, more code that is present and wrong, unreachable, or unmeasured.

Each chunk is independently reviewable and states what it cannot prove. No Rust
toolchain exists in the workspace these are written in, so no chunk's Rust is
compiled before it merges, and every chunk says which of its claims rest on a
reading of source instead of a run. The Python gates run for every chunk:
`check_upstream_parity` with and without `--write-report`,
`check_ci_test_execution`, `check_repo_hygiene`, `check_shared_frontend`,
`check_platform_conversion`, `compile_translations --check`,
`build_unified_locales` and `python3 -m unittest discover -s tools/tests`.

## Before any chunk: what master's own runs said

The baseline's five runs have now finished. Master at `656179b` is three green
and two red, where `c2b47ce` was one green, four red and one cancelled without a
verdict:

| Run | Workflow | Verdict | What it settled |
| --- | --- | --- | --- |
| 46801025045 | Windows build | **success** | First green Windows run since `7c603a7`. PR #171's sealed-store fix passes, and so does its `#[cfg(windows)]` destination-guard arm — the bet that Windows answers an invalid name with something other than `NotFound` held. |
| 46801025164 | X2Go KDrive | **success** | A verdict at last, in 3m25s, after the 30m21s cancellation at `c2b47ce`. |
| 46801025071 | Backup portability | **success** | Green at every commit since `7c603a7`. |
| 46801025140 | Debian build | **failure** | The offline workspace tests (step 10) and CTest (step 16) pass, so the `.deb` builds again. Two checks the failures were masking both reproduce: the live protocol step (13) fails with `live_ftp_reconnect_close_race` FAILED and exit 101 while its thirteen neighbours pass, and the custom-prefix Make install (17) fails with `[make] the desktop selected '' for x-scheme-handler/sftp, not sshboss.desktop`. Steps 18 to 21 — the CMake twin, the file-manager actions, upgrade and removal, the portable upload — are **skipped**, so the CMake prefix install has still never executed anywhere. |
| 46801025028 | Android build | **failure** | The Rust workspace suites (step 10) pass and so does the release APK check (step 17), which is where the DevTools socket failure at `7c603a7` came from: **it did not reproduce**. The job is red one step later, at the emulator smoke (23), whose own assertions all passed — the log reports the smoke test passed and that the packaged app owns no TCP listener — and then dumps the same `Pixel Launcher isn't responding` dialog coordinates five times before exiting 1. |

Two consequences for the chunks below. Chunk 2 is no longer waiting on anything:
the live step ran, and the case PR #169 rewrote still fails at the merge commit,
so the close really does not cancel the parked dial. And chunk 3's Android item
changed shape — the release socket check has now passed once with no change to
anything that could have caused it, which makes the confounder theory in §1.4
untested rather than supported, and the emulator smoke's tail is a new red that
attributes nothing.

Two later docs-only commits added three more refusals to this record without
changing any code at all. At `ff5e3ff` (PR #179, this file's own refresh) the
X2Go fixture install timed out at its twelve-minute budget and the Android
launch check refused inside its socket census; at `27f5bfa` (PR #180, the readme
rewrite) the Debian vault-lifecycle smoke timed out waiting for a file chooser
to close while the same run's gate job passed the gates and the 312-case suite.
Each of the three suites passed at the commit before or the commit after its
refusal, on identical code, and nothing reran any of them — which is what chunk
8 schedules, and index row D11.

---

## Chunk 1 — Make "only if newer" mean what it says

**Why:** The transfer filter a user sets to leave up-to-date files alone is
implemented at four sites, each of which wrapped the reads the comparison needs
in an `if let` that only ran when every one of them succeeded, so a timestamp
that could not be read skipped the comparison and transferred the file anyway:
`queue.rs:414` (local to remote through the ASCII path, both sides read),
`queue.rs:1288` (download into a granted folder, the destination read and the
source taken from the listing), `queue.rs:1338` (download into an OS path with
ASCII staging, the same pairing) and `queue.rs:1981` (local to local, both sides
read). "Only if newer" silently becomes "every file", which on a large tree is a
transfer nobody authorized and, on a metered link, a cost. Nothing in the queue's
own test module mentioned `newer_only` at all before this chunk. Audit §2, first
P1 item.

**Work:** Give the filter the doctrine the destination guards already have —
a check that could not be made is not an answer, and proceeding on it applies a
policy nobody was able to evaluate — by adding a side type, a verdict type and
four readers beside `destination_state`, and routing three of the four sites
through them. The fourth, the granted-folder download, keeps its permissive
reading and says why at the site, because a bridge that answers a missing
document and an unreadable one identically cannot support a refusal without
failing the first download into every empty folder.

**Done when:** All three OS-path sites refuse an item whose timestamps could not
be compared, naming the file and the operating system's reason; the granted-folder
site still transfers and carries the contract in a comment; the ordinary
behaviour is unchanged and covered — a destination that is up to date is still
skipped, one that is missing still transfers, a directory destination still
transfers, and a source timestamp of zero still transfers; and the classification
cases run on every platform, the site case being split into two arms because a
POSIX platform and Windows fail a stat for different reasons.

**Cannot prove:** The ASCII download site's wiring still has no case: its check
sits inline inside `execute_task`, so reaching it means building a
`QueuedTransferTask` and the queue around it — a harness, not a case. The ASCII
upload site's wiring now runs: `ascii_upload_with_newer_only_reaches_the_remote_site`
drives it against `StatOnlySession`, a double this module added whose `stat`
answers from a preset and whose other required methods panic. What remains a
reading of the source is one match arm, not two.

**Progress:** Implemented on this branch in `crates/sshboss-service/src/queue.rs`
alone. One verdict type (`NewerCheck`) and four readers (`newer_only_source`,
`newer_only_local_destination`, `newer_only_remote_destination`,
`newer_only_entry_side`) sit beside `destination_state`, and
`newer_only_decision` combines them; the three OS-path sites route through it and
the granted-folder download keeps its permissive reading with the contract now
written at the site. Two shapes stay transfers rather than becoming refusals,
both because they are not a check that failed: a path that is not there, so a
first copy into an empty folder still works and a missing source still fails on
the copy's own wording, and a timestamp of zero, which is what an FTP server
without `MDTM`, an S3 prefix and a filesystem that will not date a file all
answer. Five cases run on any one platform — the refusal, the skip that still
happens, the shapes that still transfer, the local copy's own site, which has a
Windows arm and a non-Windows arm, and the upload site end to end against a
session double — and no ledger suite can cite them, because `CASE_SOURCES` has
no key for `queue.rs`. Not compiled. The Windows arm repeats
the bet PR #171's destination-guard case made — that Windows answers an invalid
name with something other than `NotFound` — which the green Windows run at
`656179b` confirmed for that case and cannot confirm for this one. The three rows
whose notes this touches (`gui.local-to-local`, `transfer.ascii-automatic`,
`platform.android-saf-session-transfers`) record all of it in prose rather than
in `checks`, since no suite can cite a case that lives in `queue.rs`.

*After the merge.* "Not compiled" turned out to be load-bearing. PR #172 landed as
`9d2c62f` and the first toolchain to look at these cases rejected two of them:
`error[E0282]: type annotations needed` at `queue.rs:3385` and `:3485`. The cause
is the generic `E: Display` on `newer_only_remote_destination` meeting a binding
of the form `let remote = Ok(Some(remote_entry(...)))` — an `Ok` says nothing
about the error type, so inference has nothing to hold. The library target
compiled; only the test target failed, and it took four workflows down with it
(Debian's offline step and its `.deb` build, Windows' `cargo test --workspace`,
and Cross-OS backup portability, all reporting the same two errors), which is why
the live step that was meant to judge chunk 2 never ran. All six bindings of that
shape in the test module now name
`Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError>` — the two that
failed, the two identical ones this run happened not to report, and the two that
were already annotated — so nothing depends on which of them a given rustc
chooses to name. The generic parameter itself stays: production passes the
`ProtoError` that `RemoteSession::stat` returns, and the bound is what lets the
classifier format a reason out of any protocol's error type.

*After the audit refresh (`0f42bca`).* Two of this chunk's open ends closed
without touching production code. The Windows arm's bet — that Windows answers
an invalid name with something other than `NotFound` — is now confirmed six
times over, by every Windows run from `ff34541` through `27f5bfa`
(46826014746, 46837217422, 46847072265, 46856498685, 46866201497,
46872928580), each of which ran the workspace suite containing the split site
case. And the upload site's wiring is executed rather than read:
`ascii_upload_with_newer_only_reaches_the_remote_site` and its `StatOnlySession`
double drive `upload_staged_or_binary_file` through the refusal and the skip,
with every other required trait method panicking so a leaked transfer fails the
case instead of transferring. The download site's arm stays a reading of
`execute_task`, for the reason the *Cannot prove* paragraph gives.

---

## Chunk 2 — Let a close cancel a dial that is still parked

**Why:** Master's own live case says a tab closed while its dial waits at a
server's login answers 400 `Connection timed out after 30 seconds.` where the
guarantee PR #169 wrote into the case is `Connection was cancelled.` (§1.2). The
user waits out a connection timeout for a cancellation they already performed,
and is told the wrong reason. Audit §2, second P0 item.

**Work:** Measure before changing anything. The audit's mechanism is a
hypothesis: `handle_tabs_close` takes `session_key_lock` and the `state` mutex,
performs vault-backed file I/O through `auto_reconnect::load`, and only then
clears the reservation, while `connect_tab` needs the same `state` mutex after
its dial. The first deliverable is a case that times a close against a parked
dial and fails if the close waits for the dial, so the fix has something to
answer to and a future regression has something to trip. Only then move the
cancellation ahead of the I/O — clear the tab and its reservations first, or
persist the auto-reconnect change outside the locks.

**Done when:** The timing case exists and passes, `live_ftp_reconnect_close_race`
is green in the Debian job's live step, and the close's latency no longer depends
on a dial's timeout.

**Cannot prove:** The mechanism. The live step ran at `656179b` (run 46801025140)
and reported the failure, so the symptom is confirmed and unmasked, but an
annotation is an excerpt: what the close was doing while the dial waited is still
a reading of `lib.rs:7305-7324` rather than an observation, and only the timing
case this chunk adds can settle it.

**Progress:** Implemented on this branch in `crates/sshboss-service/src/lib.rs`
alone — and the mechanism is not the one §1.2 hypothesised. The vault I/O under
`handle_tabs_close`'s locks never runs for this tab, which was opened from an
inline session and so has no saved site to clear an intention for. What makes a
close wait is `config_activity`: `dispatch_async` takes a shared permit for every
ordinary request and an exclusive one for the requests
`needs_exclusive_config_activity` names — `/api/tabs/close` among them — and
holds it for the whole dispatch. A dialing dispatch therefore owns a shared
permit for as long as it dials and a close queues behind it; and because a
waiting writer blocks new readers, every other request in the application queues
behind that close. The dial answers at `timeout_secs`, thirty by default, while
its reservation is still in place, so `connect_tab` reports `Connection timed out
after 30 seconds.` and only then lets the close through. That is the annotation
the live case produced at `7c603a7` and again at `656179b`, and it means the wait
was the cause of the wrong reason rather than a second symptom of it.

What changed: `InnerState` gained `dial_cancels`, a `tokio::sync::Notify`
registered wherever a connection is reserved (`open_tab_async`,
`reconnect_tab_async`, which is also the pair `auto_reconnect_tick` dials
through) and again before the host-key verification dial in `verify_tab_async`,
which dials under the reservation the challenged dial left in place and would
otherwise be the one dial a close still cannot reach. The handle is removed by a
`DialCancellation` guard when `connect_tab` returns, however it returns, so a
signal cannot outlive the dial it was meant for. `connect_tab` races the dial
against that notify in a `biased` `select!` and, when the notify wins, clears the
reservations it owns and answers
400 `Connection was cancelled.` — the wording the two existing cancellation
checks already use. `cancel_dial` sends the signal, from two places:
`dispatch_async`, before it asks for the exclusive permit, because asking first
is what deadlocks it; and `handle_tabs_close` itself, for the callers that
dispatch synchronously and so never ask for a permit. The teardown still runs
under the permit, so what a close is exclusive against is unchanged.

The timing case is `tabs_close_does_not_wait_for_a_parked_dial`. A
`tokio::net::TcpListener` that accepts a connection and then says nothing parks
an FTP dial opened with `connect_timeout: 15` exactly as the login gate does, so
the case needs no server, no `SSHBOSS_LIVE_FTP` and no POSIX error number, and it runs
in the offline service suite that the Debian, Windows and both Android jobs run
(`--skip live_` in three of those four steps, and this case is not a `live_`
case). It asserts that the close
returns 200 in under five seconds, that the dial then answers 400 with
"cancelled" in it, and that no reservation, pending site, tab or cancel handle
survives. Before this change it fails in both halves at once: the close takes the
dial's fifteen seconds, and the dial reports its timeout.

What the signal must not do is cancel a dial whose close is going to be refused.
`handle_tabs_close` refuses a close for a remote external editor still holding
staged changes, and `dispatch_async` refuses one earlier still, through
`config_dispatch_error`, for a vault that failed to open or a restore recovery
still pending. Only the first can be settled from the state lock `cancel_dial`
already holds, so it asks that question through `remote_edit_open_for_tab` — the
same predicate the close itself uses, now shared rather than duplicated — and
leaves the dial alone when the answer is yes. `a_refused_close_leaves_the_dial_running`
pins it: a three-second dial, a remote edit opened on that tab, then a close that
must answer 409 — and must take the dial's three seconds to do it, because a
close that was not allowed to cancel still has to wait for the shared permit the
dial holds — while the dial goes on to report its own timeout rather than a
cancellation and the staged edit the refusal protects is still there. The second
refusal cannot be checked without the permit, and taking the permit before
signalling is the deadlock this chunk removes, so that close does cancel: it is
answered 503 promptly, having already torn down a connection it never got to
close, and in the product the tab stays open reporting a cancellation nobody
asked for. A freeze lasting a whole connection timeout, holding every other
request in the application with it, was judged the worse of the two;
`a_close_refused_for_the_configuration_still_cancels_the_dial` records that
choice as behaviour instead of leaving it as prose.

Both cases construct a fresh open, and that bounds what they can see:
`open_tab_async` inserts into `state.tabs` only when its dial connects, so a tab
whose dial was cancelled or timed out was never in it, and neither case can
assert that a refused close left the tab open behind it. The tab this guard
matters for in the product is a reconnecting one, which is in `state.tabs` and
does stay there. What the cases judge instead is the dial's own answer — timed
out, or cancelled — which is the half that separates "left alone" from "torn
down", and the close's status and latency. The first version of these two cases
asserted a surviving tab, reservation and cancel handle as well; all three are
gone by the time a refused close can be answered, because the refusal is what
lets the dial run to its end and clean up after itself.

*Closing the chunk.* Every clause of *Done when* now carries evidence. The
timing case and the two refusal cases merged at `9d2c62f` and run in the offline
service suite in every run since. `live_ftp_reconnect_close_race` is green in
the checks job's live step (step 13) in every run that reached it after the fix —
`46826014708` (`4629b65`), `46847073206` (`6872e35`), `46856498662`
(`3729d1e`), `46866201580` (`ff5e3ff`), `46872928604` (`27f5bfa`) — and the one
run that did not reach it, `7254497`, stopped at step 7 for an unrelated
reason. The latency half of the timing case — a close answered in under five
seconds against a fifteen-second dial — is what settles the mechanism: the wait
lived in the permit queue, and removing the queue removed the wait as an
observation, not only as a reading of `dispatch_async`.

Still unproven. Nothing here was compiled, so whether the live case is green is
for the Debian job's live step to say — it is the only judge, and it runs only
there. No case exercises a cancelled SSH or TLS dial, where abandoning the future
mid-handshake could leave a client library holding a thread or a socket; the
argument that it costs nothing new is that the timeout path already abandons the
same future, which is a reading and not a run. And the other requests that need
the exclusive permit — `/api/cleanup`, `/api/vault/lock`, `/api/backup/import`,
`/api/editor/external/close` — still queue behind a parked dial, because whether
a vault lock or a cleanup should cancel a connection somebody else started is a
decision this chunk did not make.

---

## Chunk 3 — Remove the confounders so the masked checks report something true

**Why:** Two of the three masked checks failed for reasons that may not be the
product, and the third has now passed once without anything changing that could
explain it. The Android release check ran at `656179b` and reported no DevTools
socket; at `7c603a7` it reported one. Nothing in the tree enables a socket in a
release build (`prepare_android_project.py:189-190` gates on `BuildConfig.DEBUG`
and `crates/sshboss-tauri/Cargo.toml` has no `devtools` feature), so one of the
two observations was about something other than the app — the confounder named in
§1.4 is the emulator smoke's `adb forward tcp:9222`, opened twice and never
removed, while its sibling `android_saf_smoke.sh:91` traps the same forward on
EXIT. The Debian scheme smoke reproduced verbatim at `656179b`: it fails at the
`xdg-mime query default` half after the cache and the default both succeeded, and
prints nothing that separates its causes — and because its step exits non-zero,
the CMake twin at `debian-build.yml:341` was **skipped** again, as it has been in
every run since it was written. Beside those, the Android job's new red is the
emulator smoke's tail: every assertion in it passed, and the step then failed
after dumping one `Pixel Launcher isn't responding` dialog's coordinates five
times, which tells a reader nothing about what timed out or why. Audit §2, and
the two "Development:" lines in §1.3 and §1.4.

A fifth confounder is in no script. The repository commits no `Cargo.lock`: it is
neither tracked nor ignored, and the only mention of one anywhere in the tree is
`docs/license-change-review.md:26`, which tells a reviewer to consult it. Every
job therefore re-resolves the whole graph from crates.io — the Windows log at
`9d2c62f` opens with "Updating crates.io index / Locking 635 packages to highest
compatible versions" and goes on to compile two `sha2` majors side by side — so
the same commit can resolve differently on two runs, and a dependency release can
move master with nothing in the tree changed. That is the same class of problem as
a forwarded port that makes one socket check report two different things, only
wider, and it is invisible in every annotation because nothing fails.

**Work:** Bash and Python only, which is why this chunk can be verified where the
Rust chunks cannot. Remove the forward in a trap, and make the release socket
check attribute a socket to a live owner rather than to a name — printing the
pid, the socket inode and whether `/proc/<pid>/fd` references it — so that a
second observation either names the app or names what else was listening. Make
the scheme smoke print the backend `xdg-mime` chose, whether `mimeapps.list` was
written and what it says, and whether `gio mime` agrees. Let the CMake smoke run
even when the Make one fails, so one environment problem cannot hide the other
installer. And make the emulator smoke say what it was waiting for when a dialog
it cannot dismiss ends the run, instead of printing the dialog's coordinates
until the step's own timeout. The stubs that
already read these scripts — `tools/tests/test_android_release_signing.py`,
`test_android_saf_smoke.py`, `test_desktop_uri_smoke.py`, and the two that read
`android_emulator_smoke.sh` without pinning its dialog wait,
`test_android_application_id.py` and `test_android_pause_during_restore.py` — are
the gates, and they run here. Committing a `Cargo.lock` is the one item in this
chunk that cannot be done here: it takes a single `cargo generate-lockfile` on any
machine that has a toolchain, and this workspace has none, so writing one by hand
would mean inventing 635 checksums.

**Done in this branch** (bash and Python only; no Rust was compiled or run): the
emulator smoke's `cleanup()` removes `tcp:9222`
(`tools/android_emulator_smoke.sh:16`), which covers both of its opens (`:73` and
`:92`); `tools/android_saf_smoke.sh` runs its harness as a child instead of
`exec`-ing the shell away, so the EXIT trap that could never fire now does (`:91`,
`:96`); the release socket check keeps every row it matched, reads the row's inode
and names whichever processes hold `socket:[inode]` in `/proc/<pid>/fd`, and keeps
"no fd table this shell may read" distinct from "nobody owns it"
(`tools/android_release_launch_check.sh:73-89`); the scheme smoke prints its XDG
homes, every `mimeapps.list` row it can see, the query's own answer, `gio mime`
and the cache row before it fails (`tools/desktop_uri_smoke.sh:100-125`); and the
CMake prefix twin carries `if: ${{ always() }}` so it runs even when the Make twin
fails (`.github/workflows/debian-build.yml:345-346`).

The Android red has a **named mechanism**, and it was not the picker's retry
bound: `tools/android_select_saf_folder.py` recognised only the literal
`Process system isn't responding`, while the dialog CI showed said **Pixel
Launcher** isn't responding. The loop therefore polled a dialog it could have
answered, never tapped *Wait*, and gave up printing coordinate tuples. The driver
now matches any label ending in `isn't responding`, answers it with *Wait*,
records a dialog that offers no *Wait* as unanswerable instead of polling it to
the bound, and on giving up reports the screen it wanted, the phase it reached,
how many dialogs it answered and whose they were, the unanswerable one with its
buttons, how many times the last screen repeated unchanged, and one line per
labelled control. Five cases in `tools/tests/test_android_select_saf_folder.py`
pin that against the launcher's own wording and against a dialog with no *Wait*.

A fifth check joined the list while this was being written. The X2Go job at
`ff34541` (run `46815452200`) was **cancelled inside** its fixture install: the
job ran 30m16s against `timeout-minutes: 30`
(`.github/workflows/x2go-integration.yml:15`), step 5 ended `cancelled`, step 6 —
`cargo test -p sshboss-proto --test live_x2go` — was skipped, and the only verdict
was a cancelled run. The step had no bound of its own and installed with
`apt-get -qq`, so nothing in the log says whether apt was slow or hung, or which
package it was on. The install now has `timeout-minutes: 12` and installs without
`-qq` (`:22-34`), which makes the next cancellation name the fixture step and
leave the cases their budget.

**What the first run of these changes showed** (`f41d953`, the merge of PR #174):

- The CMake prefix smoke **executed for the first time in any run** and failed
  with the same sentence as the Make one: `[cmake] the desktop selected '' for
  x-scheme-handler/sftp, not sshboss.desktop`. Two installers, two prefix trees,
  one identical failure — so whatever causes it is common to both, which is the
  script's own isolated XDG environment and the runner's `xdg-mime`, not a defect
  in either installer. That is the second of this chunk's "done when" conditions
  met, and it is the first evidence that the scheme failure is not a packaging
  bug.
- The X2Go job passed end to end, fixture install and `live_x2go` cases both, so
  the 30-minute cancellation at `ff34541` was a slow or hung `apt-get` on that
  runner rather than a permanent condition. The new 12-minute step bound was not
  needed this time; it exists so the next one names the step.
- Chunk 2 is **judged and green**: Debian's `Exercise live protocol integration
  tests` step passed at `ff34541`, which is the first run of the dial-cancel
  fix, so `live_ftp_reconnect_close_race` no longer fails.
- The Android job failed at the same step, but with a report that finally says
  something. The release launch check printed the row it matched verbatim —
  `0000000000000000: 00000002 00000000 00010000 0001 01 76571
  @webview_devtools_remote_11571` — and then
  `inode 76571: held by no fd table this shell may read`. Four facts come out of
  that. It is an **abstract** socket (`@`); it is **listening** (flags `00010000`
  is `SO_ACCEPTCON`, type `0001` is `SOCK_STREAM`), so anything on the device can
  dial it; the pid in its name, **11571, is the release process's own**, because
  the grep is anchored to that pid; and the fd scan could not name an owner,
  because `adb shell` runs as `shell` and cannot readlink an app process's or
  adbd's fd table. That last part is honest and, on a non-rooted device,
  inconclusive **by construction** — a first attempt that could only ever answer
  "no owner I may read".
- The forward is gone from that run, because `cleanup()` now removes it, and the
  row was still there. That retires §1.4's confounder theory as stated: an
  `adb forward` is a mapping adbd keeps plus a connection it makes on demand, and
  neither creates a *listening* row in `/proc/net/unix` named for a pid. What is
  left is a socket that some process with pid 11571 opened, and the only process
  with that pid at that moment was the release build.

So the check now decides the question two ways that need no root, both placed
after the listener check — which needs the process alive to mean anything, and
would otherwise pass on an app this script had already killed. It force-stops the
app and re-reads `/proc/net/unix`, reporting whether the row went with the
process, which makes it the app's own, or survived it, which makes it a leftover
under a reused pid. And it lists every `webview_devtools_remote_<pid>` row on the
device with that pid's liveness, so one matched row can be seen against the debug
build's. Beside that, `tools/prepare_android_project.py` now refuses a generated
`MainActivity` whose `setWebContentsDebuggingEnabled` call has no
`BuildConfig.DEBUG` guard within three lines, and quotes the lines it objected
to: its own injection is guarded, but it is skipped whenever the template already
contains the call, so the template's form is what ships in the signed artifact and
nothing in this repository had ever read it. Three cases pin the probes in
`tools/tests/test_android_release_signing.py` and the two forms of the generated
project in `tools/tests/test_android_application_id.py`.

If the row turns out to be the release process's own, this is a defect in the
shipped Android artifact rather than a CI artifact: anything on the device could
attach to the window that holds the vault. Nothing in this repository enables it,
so the call would be arriving in the generated Tauri Android project, which is not
in the tree — which is exactly why the generator now reads it and says what it
found.

One channel fact came out of that run and changed the work. A job log lives on a
blob host (`productionresultssa*.blob.core.windows.net`) that is not reachable
from where these verdicts are read, so **annotations are the only channel**. The
Android scripts already reach them: `tools/run_cargo_ci.py:28-39` turns the last
34,200 characters of a failed child's combined output into up to nine chunked
`::error` annotations, which is why the picker's new report and the socket
check's new inode lines need no further help. The desktop smoke is a plain
`run:` with no such wrapper, so its evidence — printed to stderr in the commit
above — went into the log and nowhere else. It now goes out as `::notice::` lines
on stdout, which the runner parses into annotations, and two cases in
`tools/tests/test_desktop_uri_smoke.py` pin that: one drives the stub to the
empty answer CI actually produced and requires the notices to separate "the list
says `sshboss.desktop`" from "the query answered nothing", and one requires the
same of a wrong answer.

**Result at `4629b65`.** Both probes decided something on their first run, which is
the argument this chunk was making rather than a claim it was asking a reader to
accept.

The desktop smoke's notices said that the registration row, the prefix's cache row
and `gio mime`'s resolution all named `sshboss.desktop`, and that only `xdg-mime
query default` answered `''` — with the `XDG_DATA_DIRS` notice showing the prefix's
`share` and nothing else, so no `shared-mime-info` database was in the search path
for that query's backend to consult. Four commits had failed this step on that one
witness, and each failure skipped the rest of the `.deb` job. The claim therefore
moved to the row the desktop reads plus the resolver `gio open` actually uses; the
query is a notice beside them, `XDG_DATA_DIRS` keeps the system directories it used
to drop, and `gio` is a required tool (`tools/desktop_uri_smoke.sh:94`, `:100`,
`:163-186`). Four cases were rewritten to that meaning — a registration that names
another entry and a resolver that names another entry both refuse; an empty or
disagreeing query does not — plus two for a registration that exits 0 without
writing the file and for a missing `gio`. The case the ledger cites by name,
`test_a_database_that_selects_something_else_is_not_the_claim`
(`docs/upstream-parity.json:4429`), kept its name and changed its meaning, so no
citation moved.

The Android survivor probe attributed the release socket to the release process:
the row went when pid 11773 was force-stopped, so §1.4 stops being a question about
CI and becomes a defect in the shipped artifact, with the dependency reading that
follows recorded in §1.4's result paragraph and in §2's new P0 item. What this
chunk adds to it is evidence rather than a fix, because the two candidates cannot
be separated here: the build step now reports the digest and size of every library
it packaged into `jniLibs`, of every `libsshboss_tauri.so` inside every APK it
produced, of every one under `target/`, and of the resolved
`tauri`/`tauri-runtime-wry`/`wry` versions in the `Cargo.lock` that build generates
but the repository does not keep (`.github/workflows/android-build.yml:266-365`);
and the launch check names the process behind every socket row on the device — the
fact pid 1552 was missing — and reports `ro.debuggable`, the two
`/data/local/tmp/*-command-line` files and the WebView provider
(`tools/android_release_launch_check.sh:107-155`).

One new red arrived beside them and is not explained: the native window smoke
(`.github/workflows/debian-build.yml:210`) timed out at this commit after passing at
`f41d953`, in a commit that touched nothing it runs, and its four diagnostics went
into a log nobody can open. They are notices now (`:271-275`), flattened and
`%`-escaped, pinned by `test_the_debian_smokes_report_which_of_their_causes_happened`
in `tools/tests/test_desktop_uri_smoke.py`. It also
skipped steps 12-17, which is why the Make prefix's scheme smoke has no verdict at
this commit while its CMake twin does.

**Result at `7254497`.** All five workflows ran, and both of the probes this chunk
added decided something — one of them against the conclusion the previous run had
supported.

The build step identified the library the signed APK carries, and the digest is one
value in all three places, which retires the stale-debug-library candidate without
needing a device:

```
packaged gen/android/app/src/main/jniLibs/x86_64/libsshboss_tauri.so: ee76d4e0542e6f63 44755240 bytes
app-universal-release.apk packs lib/x86_64/libsshboss_tauri.so:      ee76d4e0542e6f63 44755240 bytes
built ../../target/x86_64-linux-android/release/libsshboss_tauri.so: ee76d4e0542e6f63 44755240 bytes
packaged gen/android/app/src/main/jniLibs/arm64-v8a/libsshboss_tauri.so: 47a6dab9b69a7cbc 44059168 bytes
app-universal-release.apk packs lib/arm64-v8a/libsshboss_tauri.so:       47a6dab9b69a7cbc 44059168 bytes
built ../../target/aarch64-linux-android/release/libsshboss_tauri.so:    47a6dab9b69a7cbc 44059168 bytes
```

with `resolved tauri 2.13.0` and `resolved tauri-runtime-wry 2.13.0` beside them.
The resolved `wry` line is missing for a reason worth recording on its own: a step
publishes at most ten annotations of a level, this probe emitted eleven, and GitHub
dropped one — the one the whole dependency reading turns on. It reports eight now,
having skipped cargo's byte-identical `build/<crate>-<hash>/out` twins and folded the
three versions into a single line with `wry` first.

The launch check's device-wide listing then answered the question the survivor probe
had answered wrongly. The second row named pid 1526, and the listing named the
process: `com.google.android.googlequicksearchbox:search`, alive, holding the same
kind of row, on an image whose `ro.debuggable` is 1 with both
`/data/local/tmp/*-command-line` files absent. On such an image a process that hosts
a WebView gets a DevTools socket whether its own code asked or not, so a row that
dies with the release process attributes the row to that process and still says
nothing about this repository's library. §1.4's P0 is retracted and §2 carries the
retraction: the check counts the live foreign rows, reports the image's behaviour and
names the process when there is one, and refuses only when this build is the only one
on the device with such a row; and the artifact-side question moved to the build
step, which scans every library it packages for `setWebContentsDebuggingEnabled` —
in the binary exactly when wry's call is compiled in — and fails the build when a
release one carries it (`.github/workflows/android-build.yml:299-365`,
`tools/android_release_launch_check.sh:115-131`, `:202-215`).

A second run at `6872e35` repeated the Android half of it exactly, on another
emulator instance: the foreign row was pid 1528 instead of 1526 and still
`com.google.android.googlequicksearchbox:search`, still alive, still `ro.debuggable:
1` with both command-line files absent, and the annotation cap still dropped the
resolved `wry` line. It also showed what a digest here is not: the library bytes
differ between the two runs at identical sizes, with no Rust source changed between
the commits, because `ui/scripts/build.mjs:15-24` stamps the embedded frontend with
a minute-precision build version. The stamp honours `SOURCE_DATE_EPOCH`; no workflow
sets it.

Debian's `.deb` job settled the scheme question the other way: the custom-prefix
CMake install **passed** for the first time, so the claim that moved to `gio mime`
plus the registration row is the claim the delivery actually satisfies, and four
commits of red were the check's fault rather than the packaging's. The Make twin did
not run — it was skipped behind the native window smoke — so it is unconditional now,
and both prefixes get a verdict from one commit.

That smoke failed again and this time said nothing at all: its four notices never
ran, so the failure came through a path that emits no workflow command, and the run's
entire annotation was `Process completed with exit code 1`. The step runs through
`tools/run_cargo_ci.py` now, the channel every cargo and unittest line in these
workflows already uses. Re-reading the `4629b65` annotations beside the new ones also
showed what that run's own dump could not: it listed a window named `SSHBoss` and one
named `sshboss-gui` while reporting that no window had opened, because the dump was
taken with `search --name ''` — no visibility condition and no pid condition, so a
strictly wider set than the poll considered — and printed names only. The poll itself
was `xdotool search --onlyvisible --pid "$app" --name "^SSHBoss"`, which xdotool reads
as *viewable* AND (*this pid* OR *this name*), because it combines its tests with OR
unless `--all` is given: any viewable window called SSHBoss satisfied it whoever owned
it, while the listener check that follows audits the application's pid. The claim is
two stages now — a viewable window of this process, then that window's title — and
every window in the dump carries its id, its pid or `no _NET_WM_PID`, its `Map State`
and its name (`.github/workflows/debian-build.yml:210-347`). The headless-Weston step
had the same silence with four exits and no commands, and has been skipped in every
run since, so it is `tools/desktop_wayland_smoke.sh` now, run through the same
wrapper, with each refusal naming itself and the three protocol requests counted so a
timeout says which of them never arrived.

Against this chunk's *Done when*: the CMake prefix smoke has now executed **and
passed**; the Android release check named its cause, and the cause turned out to be
the emulator image rather than the shipped artifact, with the artifact's own side now
asserted where it can be decided; the window smoke has failed twice, once naming its
cause and once naming nothing, and now cannot fail without one — and the third
reading of its own annotations showed that the sentence it printed was not supported
by the dump beside it. Two of the four checks are therefore reporting something true,
one reported something true for the first time, and the fourth has not run since
`f41d953`. `Cargo.lock` is still open and is no longer only a reproducibility
complaint: the run resolved tauri 2.13.0 because nothing pins it, and a dependency
release can change what a release artifact is capable of without a commit here.

**Result at `3729d1e`** (the merge of PR #178; runs `46856498662` and
`46856498629`). **All five workflows are green**, and every check this chunk
restructured ran and passed: the `.deb` job's 21 steps all succeeded, with the
native-window smoke (11) passing on the two-stage claim's first run, the
headless-Weston step (14) passing on the extracted `tools/desktop_wayland_smoke.sh`'s
first run — so the script reproduces the pass the inline body produced at
`6872e35` — and **both** custom-prefix installs (17 Make, 18 CMake) running under
the `if: ${{ always() }}` that made 17 unconditional, which is what "both prefixes
get a verdict from one commit" meant. Android's step 16 published **nine notices,
one under a step's cap of ten**, so the folded `resolved wry 0.58.2,
tauri-runtime-wry 2.13.0, tauri 2.13.0` line survived for the first time in three
runs, and its six digest notices agree three ways per ABI — x86_64
`94c1364a0d34111e` at 44755472 bytes and arm64 `d67384edfb44f265` at 44059376,
each identical across the built tree, the packaged jniLibs and the APK entry, and
each with **no `setWebContentsDebuggingEnabled`** in it, so the step raised no
`::error::`. Step 23 then passed on the branch this chunk added: the image handed
the same kind of socket row to another live process, and the check reported that
instead of charging it to this build.

Two things this run showed that no earlier run could show.

*The shipped library changed size between two commits that changed no compiled
source.* `gh api …/compare/6872e35...3729d1e` lists eight files — two workflows,
two tools, two test modules and two documents — and nothing under `crates/` or
`ui/`. The two libraries are nonetheless 44755472 and 44059376 bytes against
44755240 and 44059168 at `6872e35`: **232 and 208 bytes larger**, with the same
three resolved versions reported both times. The build stamp cannot explain a
size delta, because `buildStamp()` writes a fixed-width `VYYYY-MM-DD-HH-MM`. So
something below the three versions the probe reports moved — a crate in the rest
of the graph, or the toolchain or cache state — and nothing in the run can say
which. That is `Cargo.lock` and `SOURCE_DATE_EPOCH` measured rather than argued
for: the artifact this repository ships is not the same bytes twice, and the
difference is now visible in a number, not only in a digest.

*A passing check publishes nothing.* `tools/android_release_launch_check.sh`
contains **no workflow command at all** — zero `::notice::` sites — and it runs
through `tools/run_cargo_ci.py`, which turns output into an annotation only on a
nonzero exit. The five notice sites in `tools/desktop_wayland_smoke.sh:49-53` and
the five in `debian-build.yml:271-275` are all inside the dump those checks print
when they refuse, so a pass emits none of them either; the only five notices the
whole `.deb` job published came from step 13's vault-lifecycle script. Everything
step 23 learned on its way to passing — how many foreign rows were live, which
process held them, `ro.debuggable`, the WebView provider, the control row at
47821 — is therefore in the job log, which is unreachable from this environment.
The failure path was made loud by this chunk; the success path is still silent, so
a green run cannot be told from a green run that saw something worth reading.

Still open: `Cargo.lock`, which takes `cargo generate-lockfile` on a machine that
has a toolchain, and which the size delta above now has a number attached to.
Closed on this branch: `SOURCE_DATE_EPOCH`, which took one exported variable in
the workflows — the Android, Debian and Windows steps that build the bundle now
export the commit's own epoch before they build it, so two builds of one commit
stamp the same string and a digest comparison can mean something — and one
notice from each of the three checks that passed silently, saying what they saw:
the native-window smoke names its window, pid and seconds, the Wayland smoke
names the three protocol counts its claim rests on, and the launch check names
its census on success and, on either refusal after the force-stop probe, the
branch that decided, which is chunk 8's second item folded into the same line.
Also still open, and now scheduled
rather than owed: the user-build Android run. A third job, `user-build`, boots a
`google_apis_playstore` image, downloads the APK the signed job uploaded and drives
it through the same check, rebuilding nothing and reporting the APK's digest first;
and the check reads `ro.debuggable` before its socket branch instead of inside it, so
the run that finds no socket — the confirming one — says which kind of image found
none, which that path did not say before. No such run has happened. And this workspace has no adb,
no emulator, no xvfb-run and no `xdg-mime`, so what is verified here is the stub
gates that read these five scripts — not one of the checks running on a runner.

**Done when:** Each of the four checks either passes or fails with an annotation
that names its cause, the CMake prefix smoke has executed at least once in a
workflow, and two runs of one commit resolve the same dependency graph.

**Where that stands at `3729d1e`:** all four checks pass, and each of them has now
produced a verdict at least once with its current wording — 11 and 14 for the first
time, 17 and 18 for the second. The CMake prefix smoke has executed and passed
twice. The third clause is **not met and is now measurably not met**: two commits
57 minutes apart, with no change under `crates/` or `ui/` between them, produced
libraries 232 and 208 bytes different in size. Neither "passes" nor "names its
cause" is satisfied on a success path, because a passing 11, 14 or 23 emits no
workflow command at all.

**Cannot prove:** A headless runner is not a desktop session and an emulator is
not a device. Passing the scheme smoke on a runner still does not establish that
a user's file manager or session default picks the entry, and a clean release
socket check still does not establish what a rooted device exposes — nor, after
one pass and one failure at different commits, which of those two observations
was about the app.

---

## Chunk 4 — Decide what the unreachable surface is

**Why:** Nine public functions in the three service modules that open with
`#![allow(unused_variables, unused_imports, dead_code, clippy::all)]` — `ops.rs`,
`tabs.rs` and `queue.rs` — have no caller anywhere in `crates/`, `ui/` or
`tools/`. Three are second implementations of features that ship elsewhere
(`read_remote_text_file` at `ops.rs:495`, `compute_remote_checksum` at
`ops.rs:1218`, `run_ssh_copyid` at `ops.rs:1254`); four are wrappers whose
encoding-aware twins are what `lib.rs` actually calls
(`read_local_text_file_via_fs`, `write_local_text_file_via_fs`,
`search_remote_bounded`, `search_local_bounded`); one is an accessor nothing
reads (`is_paused` at `queue.rs:766`); and one is a key loader that panics if the
vault's bytes are not 32 long (`load_existing_master_key` at `tabs.rs:158`). Beside them,
`check_local_conflicts_and_overlap` and its `LocalConflictError` are called only
from inside a test module, so a conflict pre-flight the `Ask` policy was written
around never runs (§2, P1 and P2).

**Work:** Delete the seven that are superseded, keep or delete
`check_local_conflicts_and_overlap` according to whether the queue wants a
pre-flight at all — and if it does, wire it where an `Ask` policy is about to be
applied, which is the only place its structured error means anything. Then narrow those
three module-level `allow` attributes far enough that dead code becomes visible
again, and drop the `#[allow(dead_code)]` at `gui_os.rs:232`, which sits on
`find_program_on_path` and its three live callers.

**Done when:** No public function in those three modules lacks a caller outside
its own test module, the pre-flight either has one or is gone, and a new dead
function produces a warning.

**Cannot prove:** Deletion is not behaviour change, and this chunk claims none.
What it cannot show is that nothing outside the workspace — a downstream build, a
feature-gated path — reached those functions; the search covered `crates/`, `ui/`
and the page.

*Evidence from the `9d2c62f` logs.* That caveat now has an instance, in a warning
rather than in a hypothetical. Windows' `cargo test --workspace` reports
`enqueue_launch_url` (`crates/sshboss-tauri/src/lib.rs:95`) as never used, and in
that configuration it is not used: its callers at `:630` and `:765` sit inside
`#[cfg(feature = "native-shell")] fn build_native_app_with_bridge`, `native-shell`
is not in `default = []`, and the same job's release step
(`windows-build.yml:87`) builds with the feature and calls it. Deleting a function
because a warning named it is exactly how a gated path gets removed, so this one
wants an `allow` that says where it is called rather than a deletion — and it is a
reminder that the nine in `ops.rs`, `tabs.rs` and `queue.rs` were searched in the
default configuration too. Beside it, two warnings are plain hygiene:
`container_file.rs:7` imports `OpenOptions` at module level while only the
`#[cfg(unix)] create_owner_file` uses it, the Windows variant delegating to
`crate::windows::create_container_private_file`, so the import belongs inside that
function; and `scp_engine_cases.rs:423` binds a callback parameter it never reads.
Eight deprecated `filetime` calls in the engine's tests — seven in
`sftp_live_cases.rs`, one at `scp_engine_cases.rs:743` — name their own
replacements in the warning text (`std::fs::set_times` with
`FileTimes::set_modified`, and `std::fs::Metadata::modified`). None of these
failed a build; they are what the same logs showed beside the two errors this
branch fixes.

*On this branch.* The nine are deleted: the three second implementations
(`read_remote_text_file`, `compute_remote_checksum`, `run_ssh_copyid`), the four
wrappers whose encoding-aware twins are what `lib.rs` calls
(`read_local_text_file_via_fs`, `write_local_text_file_via_fs`,
`search_remote_bounded`, `search_local_bounded`), the unread accessor
(`is_paused`) and the key loader whose `copy_from_slice` panics on a vault
answer that is not 32 bytes (`load_existing_master_key`). Each was grepped
caller-free across `crates/`, `ui/` and `tools/` as text, which is why the
feature-gate caveat above does not bite: a gated caller would still be a
caller in the source. The pre-flight is wired rather than deleted, and the
wiring is narrower than "call it from the queue" because of what the queue's
shape allows. `check_local_conflicts_and_overlap` takes many sources and one
destination *directory*; `QueueJob::LocalCopyOrMove` (`queue.rs:1484`) carries
one source and that source's full destination path. Calling it from
`execute_local_item_with_flags` with that path would make it join the source's
name onto a file and ask about a location nothing writes to, which under `Ask`
refuses a legitimate `merge_directories` copy whose destination tree already
holds an entry named like the source. So the two decisions that do not depend on
that shape are extracted into `local_directory_into_itself` and
`canonical_write_root`, shared by the pre-flight and by the item path, and the
item path now refuses — before the first byte moves — a source that would land
on itself, which an `Overwrite` copy would truncate in place, and a directory
copied or moved into itself or one of its own subdirectories, which
`local_copy_recursive_with_flags` has no guard against and would follow into its
own output until cancelled. The third decision, the list of destination items
that already exist, stays in the pre-flight, where `local_destination_state`
answers existence for the item path in all five policy arms and a
`merge_directories` copy is allowed through deliberately. What this leaves is
precise: the pre-flight's conflict list still has no production caller, because
no production call site has its shape — a multi-select local transfer into a
folder would give it one. The function itself gained one in chunk 6: the queue's
`Ask` dialogue retains a conflicted transfer and re-runs the pre-flight under
`Overwrite`/`Rename` before queueing it, which is where the self-copy and
directory-into-itself refusals are raised a second time. The four crate-level `allow` headers lost `dead_code`, and the
`#[allow(dead_code)]` on `find_program_on_path` — a function with live callers,
which needed no allow at all — is gone, so a new dead function warns again.
What remains of this chunk is warning hygiene the first toolchain-equipped run
will enumerate: the eight deprecated `filetime` calls, whose replacements the
paragraph above already names, and any dead item the narrowed headers now
surface in `lib.rs`.

---

## Chunk 5 — Let the ledger cite what actually runs

**Why:** at this commit, 242 of the tree's 740 Rust test attributes sat in files
no ledger row could cite, because `CASE_SOURCES` maps suite keys to specific
paths and 51 test files had no key. The tree has moved: the re-measured figure
is 253 uncitable cases in 53 files, in python3 tools/uncitable_rust_cases.py — including `queue.rs` (21), `terminal.rs` (5),
`vault_material.rs` (4) and `sshboss-proto/src/s3.rs` (7), which is where the last
three chunks' cases landed; by crate the uncitable cases are proto 73, engine 70,
platform 35, service 34, crypto 14, tauri 7, i18n 6, types 3. Fourteen citations
point at suites the ledger itself flags as not runnable on all three platforms, and
two entries cite nothing else (§2, P3). Every one of those cases is therefore
recorded in prose, and a reader cannot distinguish a row with no evidence from a
row whose evidence is uncitable.

**Work:** Add suite keys for the modules whose cases carry ledger claims, one at a
time, satisfying the citation validation at `check_upstream_parity.py:784` and the
generated links that consume the mapping; move the prose records into `checks`
where a row's claim now rests on them; and either retire the fourteen dead-suite
citations or mark them in the row's own text as pointers to a suite that runs
nowhere. The two entries that cite nothing but such suites — `lock / unlock /
property` and `S3 object versions` — are the ones to do first, because their whole
evidence is prose.

**Done when:** No case this plan's chunks added is recorded only in prose, and no
row cites a suite that no workflow runs without saying so.

**Cannot prove:** A citation is not a run. Rows that move evidence from prose into
`checks` are not thereby more verified, and the two generated reports have to be
regenerated for the anchors rather than for any change of status.

---

## Chunk 6 — One wording per refusal

**Why:** The service crate carries 20 refusal literals for unsupported operations
and 17 distinct sentences: "wildcard SSH host keys are not supported" exists with
and without a terminating period (`lib.rs:1169`, `lib.rs:13357`), the granted-folder
resume refusal exists in two lengths and two modules (`lib.rs:2247`, `lib.rs:5663`,
`queue.rs:1289`), one refusal is byte-identical thirteen lines apart (`lib.rs:9267`,
`lib.rs:9280`), and "file masks are not supported for remote moves" has a sibling
without the word remote that no punctuation rule would catch (§2, P3). Users see the
same refusal worded two ways, and a translation or a test that matches one misses
the other.

**Work:** One constant per refusal, used at every site, with the punctuation
settled once. No behaviour changes and no message is reworded beyond the
duplicates agreeing with each other.

**Done when:** Each distinct refusal exists once, and the four locales carry one
entry per refusal rather than one per spelling.

**Cannot prove:** Nothing about whether a refusal is the right answer. §5 of the
audit lists the three most likely to be reported as defects, and changing those is
a product decision this chunk does not make.

---

## Chunk 7 — Produce the evidence that can be produced here

**Why:** 28 rows need evidence rather than code, and most of it needs a device, a
third-party server or a desktop session. Not all of it does. Two named gaps are
writable in this repository: `editing.encoding-policy` has no Windows line-ending
case because the editor double there is a shell command, and `sessions.rawsettings`
asserts its accepted set family by family rather than naming every setting, so a
dropped name would not fail a suite (§3).

**Work:** Add a Windows line-ending case that needs no shell, and turn the
raw-settings families into named lists so a dropped setting fails. Then re-read
the 28 rows for anything else whose stated blocker is a harness rather than a
device, and write those down as they are found rather than scheduling them here.

**Done when:** Those two rows cite a runnable case for the part that was missing,
and the remaining evidence gaps in the triage name a device, a server or a session
rather than a case nobody wrote.

**Cannot prove:** A case that runs on a hosted runner is not the packaged
application, and `ui-*` and `gui` citations describe behaviour against synthetic
frames and a stubbed IPC.

---

## Chunk 8 — Give the three live suites a second attempt and a voice

**Why:** §1.7's three refusals all happened on trees whose code is identical to
the green run before or after them: the X2Go fixture install hung for its whole
twelve-minute budget, the Android launch check's socket verdict turned on the
emulator's pid table, and the Debian vault-lifecycle smoke's file-chooser wait
exceeded its budget under Weston. None of the three retries; none of the three
can be rerun by this process, whose manual dispatch and rerun calls return 403;
and no workflow step retries a failed sibling, so each refusal left master red
until an unrelated push exercised the suite again. Two of the three also publish
almost nothing when they refuse, which is D10 seen from the other end: the X2Go
timeout annotation names the step and not the command inside it, and the launch
check has no notice site at all.

**Work:** (1) In `x2go-integration.yml`, split the fixture install into a
download step and an install step with their own timeouts and one bounded retry,
and echo each command before it runs, so a hang names itself. (2) In
`tools/android_release_launch_check.sh`, publish one `::notice::` after the
force-stop probe naming which branch decided — survived row, own row with no
foreign peer, or pass on the foreign-row branch — so a refusal and a pass both
say what they saw; this closes D10's first row and is D3's companion. Landed on
this branch with D10: the script now emits exactly one notice on each of those
four outcomes. (3) In
`tools/desktop_vault_lifecycle_smoke.py`, give the chooser-close wait one
bounded retry with a fresh dump instead of a single budget, and title the
notice with the wait that failed — the dump already exists, and the title is
what a reader of the run sees first. (4) In the three workflows, wrap the live
step in a single bounded retry that publishes `::notice:: retried after <step>
refused`, so a flake costs a minute and a real regression still refuses twice.

**Done when:** Three consecutive master pushes run the three suites with no
refusal that a retry had to absorb, or with every absorbed refusal carrying a
notice that names the step, the command and the branch; and D10's launch-check
row closes with it.

**Cannot prove:** A retry policy turns a flake into a notice, not into a
deterministic suite. The emulator and the compositor keep their own schedules,
and a green run under them is still a statement about a runner (audit §6).

*On this branch.* Items (1), (3) and (4) have landed. The X2Go fixture install
is three steps now — apt index (4 min), packages (10 min), account and sshd
(2 min) — so a hang names itself, and the first two carry one bounded retry
each, as does the exercise step. The Debian vault-lifecycle step and both
Android emulator scripts wrap their flaky halves in the same one-retry loop
(a `run_with_retry` shell function inside the emulator-runner scripts), and the
chooser-close wait in `tools/desktop_vault_lifecycle_smoke.py` takes one bounded
retry with a fresh dump. Every retry publishes
`::notice::retried after <step> refused on attempt 1`, so an absorbed flake
names itself in the run's annotations while a real regression still refuses
twice. What remains of the chunk is its Done-when: three consecutive master
runs to judge whether the retries absorb anything, and whether the notices
name a branch every time a launch check refuses.

---

## The index — every unfinished thing, one row each

Chunks 1-7 grew out of a bug hunt, so they are ordered by what a reader of a
failing CI log needed next; chunk 8 grew out of the run record instead (audit
§1.7). This index is ordered the other way: one row per
unfinished thing, so a reader who starts from a capability in
[upstream-parity.json](upstream-parity.json) lands on the chunk or the audit
section that owns it. It makes no claim of its own — every row points at text
already in this file or in the
[audit](incomplete-features-needing-development.md) — and the counts are the
checker's, not a recount:

    $ python3 tools/check_upstream_parity.py | tail -2
    Evidence recorded per platform (android: 166, linux: 178, windows: 172); 78 of 187 entries verified.
    Upstream 246bbd42342c4443bd9ff806e91dc0bca9f83869: 40 commands, 13 SSHBoss-specific entries,
    15 feature areas, 62 broad gaps; 119 granular capabilities, 47 capability gaps.

Of the 119 capability rows 72 are verified and **47 are not**. Their own triage
column in [feature-development-triage.md](feature-development-triage.md) splits
them **5 / 32 / 10**, and that split is why this index has three groups: five rows
say the code is not finished, thirty-two say the code exists and the evidence does
not, and ten are recorded decisions rather than work. Group D lists the unfinished
things no ledger row carries at all, because they are properties of this
repository rather than of a capability.

### A — five rows whose triage says the code is not finished

| Capability | Triage | What is missing | Where it is scheduled |
| --- | --- | --- | --- |
| `transfer.filepart-resume` | Development + evidence | GUI upload resume, ASCII resume and verified resume to granted folders are refused, and FTP/SFTP download resume needs explicit best-effort consent because neither pins an atomic source snapshot; a lost S3 multipart record now succeeds and reports instead of failing | audit §2 |
| `security.gssapi-and-tunnels` | Development + evidence | Windows SSPI has no fixture; cross-realm and expired credentials; Android system GSSAPI; GSSAPI key exchange; jump-host delegation; an independent review of delegation itself | audit §2 |
| `desktop.scheme-handlers` | Development + evidence | delivery from a custom prefix now passes on both build systems (steps 17 and 18 at `6872e35`); still missing a session's own defaults, Android deep links, untrusted-URL validation and opt-in Windows registration | audit §1.3, §2 |
| `platform.debian-package` | Investigation + evidence | the `.deb` job went green at `6872e35`, but there is no published artifact to upgrade from, so upgrade and removal are tested same-payload on ubuntu-24.04 only | audit §2 |
| `desktop.remote` | Development + evidence | saved RDP passwords are not passed to viewers, tunneled SPICE with a separate TLS port is refused, every file operation on a desktop session answers `UnsupportedCapability` (`crates/sshboss-proto/src/remote_desktop.rs:936-947`, by design and documented at `:932`), and no real server has been used — the nine `ui-*` suites assert against synthetic frames | audit §2 |

Three of the five need a product decision before code (is guarded-upload resume
worth building; which remote-desktop combinations are supported; is delegation
reviewed by anyone independent), and two need an environment this repository does
not have (a Windows SSPI fixture, a real RDP/VNC/SPICE server).

### B — 32 rows whose triage says evidence, not code

Each of these has an implementation the ledger cites; what is missing is proof
against something other than a synthetic frame, a stubbed IPC or a hosted runner.
The per-row next step is the triage table's third column and is not repeated here.

| Area | Rows | What stands between them and `verified` |
| --- | --- | --- |
| Packaging/platforms (11) | `platform.make-linux`, `platform.cmake-linux`, `platform.posix-runtime-services`, `platform.terminal-and-console`, `platform.linux-file-events`, `platform.conversion-completeness`, `platform.android-saf-editing`, `platform.android-saf-local-copy-move`, `platform.android-saf-session-transfers`, `platform.android-saf-synchronization`, `platform.android-share` | a desktop session, a real device, and — for `android-share` — a sender that can build `ACTION_SEND_MULTIPLE`, which `am start` cannot |
| Sessions/configuration (5) | `sessions.site-manager`, `sessions.password-at-rest`, `sessions.proxy-settings`, `sessions.rawsettings`, `backup.full-export-import` | `sessions.rawsettings` is writable here (chunk 7); the rest need a third-party server or a device |
| GUI (4) | `gui.native-path-drop`, `gui.local-symlink`, `gui.remote-delete`, `gui.server-monitor` | a window manager and a file manager that are not the smoke's stubs |
| Transfers (3) | `transfer.ascii-automatic`, `transfer.resume-modes`, `transfer.presets` | live servers; the `live-*` citations point at suites no workflow runs (chunk 5) |
| Automation (2) | `automation.xml-action-log`, `automation.upstream-xml-compatibility` | upstream action-log samples |
| Editing/search (2) | `editing.encoding-policy`, `editing.non-utf8-encodings` | `editing.encoding-policy` needs a Windows line-ending case that needs no shell — writable here (chunk 7) |
| Security/authentication (2) | `security.proxy-isolation`, `security.gui-api-token` | an isolated proxy and an API-token audit |
| Synchronization (2) | `sync.one-way`, `sync.keepuptodate-inotify` | a device and a long-lived inotify watch |
| Desktop integration (1) | `desktop.wayland-session` | a compositor session; the headless-Weston step now runs the smoke but is not a session (audit §1.6) |

Two of the 32 are writable in this repository and are chunk 7. The other thirty
name a device, a server, a session or a sample corpus, and no amount of work here
produces that evidence.

The ledger's `not_runnable` flags are **per platform**, and they are not all
dead citations: `desktop.wayland-session`, `platform.conversion-completeness` and
`security.gui-account` each cite a suite that is flagged on one or two platforms
and runs on the platform the row actually claims. Only two entries in the whole
ledger cite nothing but suites flagged on all three — `lock / unlock / property`
(`live-dav`, `unit`) and `S3 object versions` (`live-s3`) — and neither is a
capability row, which is why no capability row's evidence is entirely prose.

### C — 10 rows that were decisions, not backlog

`automation.command-interpreter`, `automation.literal-gui-command`,
`automation.dotnet`, `automation.powershell` (four surfaces of the retired CLI),
`desktop.launcher-prefix`, `platform.prefix-lookup`, `transfer.curl-progress`,
`scp.curl-file-transfer`, `security.gui-account`, `locale.translations`. The seven `missing` rows among them are pinned by
`test_development_triage_covers_each_gap_once_without_promoting_it`, which requires
each of their lines to say `Out of scope`, so deleting one to make the count look
better fails a case; the other three are `Scope decision`, `Optional parity` and
`Optional expansion` rows the triage keeps visible for the same reason. See "What no chunk schedules" below and audit §4.

*Since this plan was written, five of the ten left this class: all four
automation rows are `partial` behind the local automation channel, and
`transfer.curl-progress` is `partial` with the line in the terminal the product
has. Of the ten, that leaves the two recorded exclusions
(`desktop.launcher-prefix`, `platform.prefix-lookup`) and three rows still open
for reasons this class does not describe: `scp.curl-file-transfer`,
`security.gui-account` and `locale.translations`.*

### D — unfinished things no ledger row carries

| # | What is unfinished | Where it is scheduled | Done when |
| --- | --- | --- | --- |
| D1 | The repository commits no `Cargo.lock`, so every job re-resolves the graph — `tauri = "2.1"` floated to 2.13.0 and wry with it | chunk 3's *Still open* | a lock file is committed and CI uses `--locked`, or the reason it is not is recorded in the audit |
| D2 | The frontend bundle carries a minute-precision build stamp, so two builds of one commit differ in bytes and no digest comparison can test anything — and at `3729d1e` the two libraries also differed in **size** by 232 and 208 bytes with no compiled source changed, which the fixed-width stamp cannot explain | chunk 3's *Still open*; **on this branch** the Android, Debian and Windows bundle-building steps export `SOURCE_DATE_EPOCH=$(git show -s --format=%ct)` | `SOURCE_DATE_EPOCH` is exported in the Android and Debian build steps. `buildStamp()` (`ui/scripts/build.mjs:15-24`) already honours it, but it tests only `configured === undefined` and then **throws** on anything that is not a positive whole number of seconds — so an exported empty string becomes `Number('')`, which is 0, and fails the frontend build rather than falling back to the clock. Whatever exports it has to export the commit's epoch |
| D3 | The release-socket finding rests on images with `ro.debuggable=1`; the device-side branch passed once at `3729d1e`, but on such an image, and no run has observed it on a user build | chunk 3's *Still open*; audit §2 — **producible on this branch, still unobserved** | one Android run against `google_apis_playstore` reports the socket verdict with `ro.debuggable: 0` — the `user-build` job boots that image against the signed job's own uploaded APK, and the check now reads `ro.debuggable` before its socket branch rather than inside it, so the run that finds no socket says which kind of image found none; what is left is a master run |
| D4 | Nine public functions in four `#![allow(dead_code)]` modules have no caller, three of them second implementations of shipping features, and `tabs.rs:158` panics on a vault answer that is not 32 bytes | chunk 4; audit §2 — **closed on this branch** for the nine, the pre-flight and the allows | each is deleted, wired or documented, and the four crate-level allows are narrowed so dead code warns again — met, except the census of what the narrowed headers now surface in `lib.rs`, which needs a toolchain |
| D5 | `check_local_conflicts_and_overlap` ships tested and unreachable, so its tests pass while the behaviour they describe does not happen | chunk 4; audit §2 — **the hazard is closed on this branch; the conflict list is not reachable and says why; the `Ask` dialogue arrived in chunk 6 and now calls the pre-flight** | it is wired into the `Ask` policy's pre-flight, or deleted with the per-item guards left as the only answer — its two shape-independent decisions (`local_directory_into_itself`, `canonical_write_root`) are shared with `execute_local_item_with_flags`, so a directory copied into itself and a source landing on itself now refuse in the product; the conflict list keeps its many-sources-into-a-directory shape, which `QueueJob::LocalCopyOrMove` does not have, and forcing it there would refuse a legitimate `merge_directories` copy. Chunk 6 gave `Ask` its dialogue as retained pending operations, and `handle_conflict_decision` re-runs this pre-flight under `Overwrite`/`Rename` before queueing, so the function has a production caller for those two refusals; its per-name conflict list still waits for a multi-select local transfer into a folder |
| D6 | 242 Rust cases in 51 files have no suite key, so a ledger row cannot cite them and a reader cannot tell an uncited row from an uncitable one; ten citations still name suites that run nowhere | chunk 5; audit §2 — **closed on this branch for the module this plan's own cases went into**: `service-queue` maps to `queue.rs`, is described in all three platforms' `suites` and named in all three `how` fields beside the same `cargo test -p sshboss-service` step that runs `service-monitor`, is flagged not runnable nowhere, and four rows now cite fifteen of its nineteen case names | the citation validator can name those modules, or the generated plan says how many uncited cases each crate has — the first branch, for one module: the validator names `queue.rs`, `test_the_queue_module_own_cases_are_cited_or_deliberately_left_out` pins its set complete so the four uncited names are recorded omissions with their reasons rather than oversights, and the uncitable count re-measured at **221 cases in 50 files** on that branch (`service`'s share 34 → 13, `CASE_SOURCES` 71 → 72 keys). The tree today reads **253 in 53 files** with 70 keys. Not met: the other 50 files stay prose-only, the generated plan still reports no per-crate count, and one class of cases has no row to be cited by — the 47 in `tools/tests/test_android_release_signing.py`, which run at `android-build.yml:100`, `:247` and `windows-build.yml:60` but pin workflow and script text, not a product behaviour. The dead-suite citations re-measure at **eleven** row-and-suite pairs (22 cases across `live-dav`, `live-s3`, `live-sftp`, `script` and `unit` - five of the eight suites flagged not runnable everywhere); this row was written with fourteen across six; the number is unchanged by this work, all fourteen were already marked as pointers in their citing rows' own text, and the two entries that used to cite nothing else now also cite `proto-dav-s3` and `proto-webdav` |
| D7 | `crates/sshboss-service` carries 20 refusal literals for 17 distinct sentences, two of them duplicated with and without a terminating period and one duplicated in two modules | chunk 6 — **closed on this branch**: the four duplicate groups are five constants used at nine sites, the sixteen sentences that were written out at 40 sites are sixteen more, and one wording per refusal is a hygiene gate | one constant per refusal — met: 21 refusal constants hold every sentence the crate words twice, the re-measured census is 61 refusal-worded literals for 61 distinct sentences with none spelled two ways, and `check_repo_hygiene.py`'s `check_refusal_wording` fails a second spelling or a refusal written beside its constant, with six cases pinning both modes, the exclusions (comments, assertions, a *server's* `not supported` that `monitor.rs` parses) and the deliberate exception for the resume refusal's two forms. The locale clause is satisfied as far as it can be measured: no locale carries one refusal in two spellings, and these are API error text the four locale files do not carry. Not decided, and not this chunk's call: whether any refusal is the right answer (§5) |
| D8 | Two broadcast channels exist and neither has a receiver: the queue's is dropped at `lib.rs:321` (so `queue.rs:1021`'s `receiver_count() > 0` guard skips building progress events) and `event_sender`'s at `lib.rs:4772`; wiring one does not fix the other, and the page polls instead | audit §2, P3 — **closed on this branch as a decision**: the page polls `/api/transfers`, and the senders plus the `receiver_count` guard stay as the cheap hook a future push listener would need, exactly as their code comments describe | both get a receiver and `RecvError::Lagged` is handled and said, or both senders and their documentation go — neither: recorded as a scope decision, wiring a push feed is a feature and not a repair |
| D10 | Three checks pass silently: `tools/android_release_launch_check.sh` has no `::notice::` site at all, and the five sites in `tools/desktop_wayland_smoke.sh:49-53` and the five in `debian-build.yml:271-275` sit inside the dump each prints when it refuses, while `tools/run_cargo_ci.py` annotates only a nonzero exit — so a green run publishes nothing about what any of them saw | chunk 3's *Still open*; audit §1.6 and §2; **on this branch** each of the three emits one success notice saying what it decided, and the launch check names its refusal branch too | each of the three emits one notice on success saying what it decided, inside the ten-per-step budget a passing step leaves almost entirely free |
| D11 | Three live suites refused on docs-only commits where the code is identical to the green runs around them — the X2Go fixture install at `ff5e3ff` (twelve-minute timeout, no output of its own), the Android launch check at `ff5e3ff` (socket census branch, unrecoverable which), the Debian vault-lifecycle smoke at `27f5bfa` (chooser-close budget) — and nothing retries or reruns them, so each refusal left master red until the next push | chunk 8; audit §1.7; **on this branch** the three suites carry one bounded retry each with a notice naming what was retried | three consecutive master runs in which every absorbed refusal carries a notice naming step, command and branch — or three clean runs |
| D9 | **Closed by reading this tree.** Two findings carried over from an older audit: the site form's FTPS selector sends `explicit`/`implicit`/`""` where the engine stores numeric modes, and `currentSiteForm` sends TLS field names the parser's allowlist supposedly did not accept | [native-feature-audit-followup-2026-11-20.md](native-feature-audit-followup-2026-11-20.md) lines 15 and 21 — a file whose own header already says it describes the tree as it was, not the implementation now | Nothing. `tabs.rs:796-807` translates `explicit`/`implicit`/`""` to `3`/`1`/removed and answers `Invalid FTPS mode '<mode>'` for anything else, under a comment that says never let an unknown value downgrade to plaintext; `tabs.rs:808-810` renames `pinned_pubkey`; the allowlist at `tabs.rs:665-742` carries both TLS spellings; and `gui_ftps_and_tls_fields_are_translated_and_fail_closed` (`tabs.rs:1520-1537`) sends the GUI's own spelling and asserts both the translation and the refusal |

D9 is the only row this index closes instead of scheduling, and it is worth
keeping as the example: a finding that was fixed before this audit's base commit
was still being carried forward as open work, because the document that recorded
it is dated and nothing re-read it. It is closed by reading, not by running — no
toolchain here compiles `tabs.rs` — so what it establishes is that the code and a
case for it exist, not that the case passes.

The other ten rows are open. D2, D10 and D11 are the cheapest: one exported
variable and a handful of notice lines, none of which needs a toolchain, a
device or a decision.
D1 and D3 need a machine this workspace is not, and D4, D5 and D8 need somebody to
choose.

### E — the order, and why

1. **D1 and D2 first**, because until they land no other item's evidence is
   comparable: a re-resolved graph means two runs can exercise different code, and
   a build stamp means two runs of the same code produce different bytes. `3729d1e`
   measured it — 232 and 208 bytes of difference between two commits that changed
   nothing under `crates/` or `ui/` — so this is no longer a hypothetical. D2 is
   closed on this branch; D1 still needs a toolchain this workspace is not.
2. **D3 next**, because it is one workflow run and it is the only outstanding
   question about a finding this process already retracted once. That run is now
   producible on this branch — the `user-build` job boots a `google_apis_playstore`
   image against the signed job's own uploaded APK — and the check reports
   `ro.debuggable` on the path that finds no socket, which is the only path that
   confirms anything; what remains is a master run to observe it.
3. **Then the decisions** — D4, D5, D8 and the three product decisions in group A —
   which are cheap to make and expensive to leave, since each one keeps a tested
   surface alive that no user reaches.
4. **Then the tooling** — D6 and D7 — which changes no behaviour but decides
   whether the ledger can be trusted to say what runs. D6 is closed on this branch
   for the one module this plan's own cases kept going into: `queue.rs` has a
   `service-queue` key, four rows cite fifteen of its nineteen cases, and a test
   pins the other four as recorded omissions with their reasons; 221 cases in 50
   files remained uncitable then (253 in 53 files today) and the generated plan still reports no per-crate count.
   D7 is closed: 21 refusal constants now hold every sentence the service crate
   words twice — the four duplicate groups at nine sites and the sixteen sentences
   that were written out at 40 more — so the re-measured census is 61 refusal-worded
   literals for 61 distinct sentences, none spelled two ways, and
   `check_repo_hygiene.py` fails either shape if one comes back. What it does not
   decide is whether a refusal is the right answer, which §5 leaves to a product
   decision.

5. **Beside all of it, D10**, which is three lines and changes no behaviour: a
   check that cannot say what it saw when it passes will keep producing green runs
   that nobody can audit, which is the failure this whole file started from.
   Landed on this branch, together with the launch check's refusal-branch notice
   from chunk 8.
6. **Beside D10, D11 and chunk 8**, because a suite that refuses on unchanged
   code and then says nothing is the same hole seen from the other end: the run
   record stops being auditable in both directions. Chunk 8's notices are a line
   each and need no toolchain, only a push.
7. **Last, the evidence**: chunk 7's two writable cases are landed on this branch —
   the editor's pre-upload line-ending policy is a function of its own with a case
   that needs no shell, so Windows cites it beside Linux and Android, and the
   raw-settings case names all twenty-two settings the row documents, so a dropped
   name fails a suite. Re-reading the remaining rows for a third gap of that kind
   found none: the eight non-verified gaps that name no device, server or session
   are all scope decisions. Group B's other thirty still need a device, a server or
   a session, and both new cases stop at the policy and the parser — no Windows
   round trip through a real editor, and no connection with the raw settings in
   force.

What no step in that order can do is make a hosted runner into a desktop session
or an emulator into a device. Every green step recorded in this file is a
statement about a runner, and the audit's §6 lists what that excludes.

---

## What no chunk schedules

The audit's §4 is a list of decisions, not work: seven `missing` rows describing
the retired CLI's surfaces, and seven more classified Out of scope, Scope
decision, Optional parity or Optional expansion. Nothing here restores a
standalone CLI, a .NET or PowerShell interface, a separate core to locate beside
a running binary, a multi-user server deployment, recursive SCP `D`/`E` wire
streams or a fifth language. If one of those becomes a goal it needs a product
decision first, and then a chunk of its own.
