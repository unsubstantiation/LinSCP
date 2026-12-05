# What is still incomplete at `add6ce9` (the merge of PR #198)

Baseline: `add6ce9832786eb0f98e01676a70b0e7e1752eb2`, the merge of PR #198, which
carried the ten chunks of the previous pass. The ledger is unchanged in shape:
**119 granular capabilities, 46 gaps** (44 partial, 2 missing), 79 of 187 entries
verified, and every gap still has a row in
[feature-development-triage.md](feature-development-triage.md).

This audit asks a different question from the last one. That pass asked *which
gaps are code and which are evidence*, and answered: almost all are evidence or
scope. This one asks **which statements the repository makes about itself are no
longer true**, because a ledger that mis-describes the tree sends the next reader
to work that is already done, and hides work that is not.

## 0. What the merge's own runs show

| Run | Workflow | Verdict |
| --- | --- | --- |
| 47480044358 | X2Go KDrive integration | **success** |
| 47480044367 | Cross-OS backup portability | **success** |
| 47480044429 | Debian build | **success**, every step |
| 47480044437 | Windows build | **failure**, step 17, "Run both automation clients against the running window" |
| 47480044404 | Android build | **failure**, step 11, the repo-state suite before the emulator |

The previous baseline (`5aadf51`) was fully green except Android, whose emulator
step failed in the DocumentsUI driver: a launcher ANR reappearing after each
"Wait" consumed the driver's whole 45-poll budget. PR #198 gave the dialogs their
own budget and pinned the job's own shape as a case. **That fix is still
unverified**: `add6ce9` is red one step *before* the emulator, so the Android run
never reached the driver it was meant to fix. What it reached instead is
`tools/tests/test_android_pause_during_restore.py`:

```
FAIL: test_a_commit_that_races_the_pause_is_not_reported_as_a_pause
AssertionError: 'WATCHER_COMMITTED' not found in 'WATCHER_NOTHING no restore journal
appeared in 2640 attempts over 60s, config/keys held 1 published keys ...'
```

A directory holding one published key, described as one where a journal never
appeared. The watcher read its "keys were already here" baseline from inside the
first stopped look, so a commit landing in the very lookup used to stop the app
was recorded as pre-existing state; the harness's 0.1 s-0.2 s timers could also
land before the watcher's first look on a loaded runner. Both are fixed on this
branch (chunk 7) - the baseline is read once before the first lookup, a dirty
directory is `WATCHER_STALE`, and the cases act on lookup numbers - and the suite
went from 257 s and a red to 17 s and green. Master stays red at that step until
this lands.

The Windows run reached the automation harness and failed there. Its only notice
was the module's `/api/status` read, so the failing line is the vault-setup POST
or the .NET half, and the annotation cannot say which: the step log is on a blob
host a reader of the annotations cannot open. Chunk 8 makes that answerable - the
harness now formats the service's own status and payload, retries the service's
`Configuration is busy; try again.` against a deadline, and names the `status=` /
`vault=` lines - but nothing here can re-run it, so the cause stays unknown.

The same runs answer one of the two others: the Windows symlink probe's
annotation says that runner created a directory symbolic link in a plain
directory and read it back, which is `gui.local-symlink`'s Windows half observed
on a runner (not on a user's machine, and not the refused-runner explanation).

## 1. Statements about the tree that are false

### 1.1 Three rows say the Debian job's own steps have never run

`platform.make-linux`, `platform.cmake-linux` and `desktop.scheme-handlers` each
say the custom-prefix desktop integration "has not run in a workflow yet". It
has. Run **47466723284** (Debian build at `5aadf51`) reports steps 17, 18 and 19
- *Build and smoke test a custom-prefix Make install*, *... CMake install*, and
*Smoke test the file-manager actions* - all `success`, and step 17 runs
`tools/desktop_uri_smoke.sh "$PREFIX_DIR" make`, whose assertions are the ones
those rows describe: the mime cache listing the entry, the desktop database making
it the scheme's default, and a named launch plus `gio open` ending in a window
`/proc` attributes to the prefix's executable.

The same claim is in a comment in `.github/workflows/debian-build.yml` above the
CMake step ("it has never executed in any run"), which was true when it was
written and is not true now.

### 1.2 Two rows say the log-failure report has not run in CI

`automation.xml-action-log` and `automation.upstream-xml-compatibility` say the
report "now exists in code but has not run in CI". The row's own `service` check
is `a_queue_record_that_cannot_be_written_reaches_the_same_user_log`
(`crates/linscp-service/src/lib.rs:26454`), which drives a record that cannot be
written, asserts nothing is reported until the page asks, asserts it is reported
exactly once with the reason, and asserts a second poll does not repeat it. That
case runs in every job that runs the service suite - Linux, Windows and Android -
so the reporting has run, repeatedly.

## 2. Development that is genuinely left

### 2.1 A surface the ledger describes and the product does not have

`crates/linscp-platform/src/terminal.rs` carries three public functions with no
caller anywhere in the tree - not in Rust, not in the packaging, not in a test:
`run_local_shell_command` (spawns `/bin/sh -c` with inherited stdio and returns an
exit code), `stderr_is_terminal`, and `launch_gui_application`.
`platform.posix-runtime-services` frames the first of them as missing evidence -
"local child stdout/stderr capture ... remains unverified" - but no product
surface reaches it, so there is no capture to verify: nothing in a GUI-only
distribution runs a local shell command. Either the surface exists and gets a
route, a menu entry and a case, or it goes.

### 2.2 A security property nothing checks

`security.gui-api-token` records what the idle package smoke does see (no
GUI-process HTTP listener) and what it does not: **the application's child
processes, and an active session**. A listener opened by a helper the app spawned,
or one that only exists while a transfer runs, is exactly the case the check
cannot see today.

### 2.3 No names above the routes

`automation.command-interpreter` and `automation.literal-gui-command` are one
finding twice: the automation channel carries the envelopes the window sends, so
a script must know `/api/...` paths. The row's own acceptance asks for a
documented route-to-action table *if literal names are wanted* - which is work
that needs no protocol, no device and no server, and which nothing in the tree
currently contains.

## 3. Evidence only these runners can produce

These are not development items and no chunk below will pretend to close them:
physical Android devices (`platform.android-*`, `backup.full-export-import`,
`transfer.presets`, `sessions.site-manager`), live third-party servers
(`sync.one-way`, `sessions.proxy-settings`, `gui.server-monitor`,
`security.gssapi-and-tunnels`, `desktop.remote`), a real desktop session
(`desktop.wayland-session`, `desktop.scheme-handlers`, `gui.native-path-drop`),
a GPU host, and a migration from a historical release
(`platform.debian-package`). The two `missing` rows and `scp.curl-file-transfer`
are deliberate exclusions: a separate-core launcher, a prefix lookup, and
recursive SCP D/E streams deferred pending a design for untrusted records.

## 4. Development chunks, in priority order

Each is independently reviewable and states what it cannot prove.

1. **What the merge's runs decided.** Read all five runs at `add6ce9`. Record the
   Android emulator verdict against the ANR-budget change; record the Windows
   symlink probe's first annotation; record whether the automation harness's
   vault half ran. Promote what the evidence supports and correct every row that
   predicted otherwise. *Cannot prove:* anything the runners did not exercise.
2. **The Debian job's last five steps are no longer untested.** Correct
   `platform.make-linux`, `platform.cmake-linux` and `desktop.scheme-handlers`,
   cite the run, and fix the workflow comment that still says the CMake prefix
   "has never executed in any run". *Cannot prove:* a real desktop session with a
   user's own defaults; these rows stay partial for that and for their Linux-only
   nature.
3. **Negative claims that are false.** Fix the log-failure claim in
   `automation.xml-action-log` and `automation.upstream-xml-compatibility`, then
   sweep every remaining "has not run"/"never"/"unverified" sentence in the
   ledger against the tree and the run history, and correct the ones that do not
   hold. *Cannot prove:* claims about runs that have aged out of retention.
4. **Audit the app's process tree while a session is live.** Build the check
   `security.gui-api-token` says is missing: walk the application's descendants
   and assert that nothing in the tree listens on anything but the authenticated
   loopback port, with the GUI process's own listener as the control. Unit-test
   the audit against synthetic `/proc` and `ss` output, then wire it where the
   desktop smoke can run it. *Cannot prove:* Android, or a helper that opens a
   listener after the audit has sampled.
5. **Retire or wire the local-shell surface.** Decide `run_local_shell_command`,
   `stderr_is_terminal` and `launch_gui_application` - no caller, no route, no
   menu entry - and make `platform.posix-runtime-services` say what the product
   actually does instead of asking for a test of an unreachable function.
   *Cannot prove:* Windows console events, as before.
6. **Name the automation actions.** Add the route-to-action table the channel's
   own acceptance asks for and pin it with a case that fails when a listed route
   disappears from the service's table. *Cannot prove:* that a third party finds
   the names natural.

## 4a. Progress on this branch

All six chunks are worked, each says what it could not prove. Chunk 1 needed the
merge's runs to finish; they did, and §0 records what they decided - including
that the Android job is red a step before the emulator, which is the chunk 7 fix,
and that the Windows automation failure's cause is unreadable.

- **2** (`e501db8`): the three Debian-integration rows cite run 47466723284 and the
  workflow comment that said the CMake step had never run is corrected.
- **3** (`b8b1460`): `engine-vault-staging` and `engine-vault-material` are suite
  keys now, so the four cases behind "has run nowhere" are cited; the XML rows and
  `platform.posix-runtime-services` say what actually ran.
- **4** (`b3a129c`): `check_native_listeners.py` walks the window's process tree,
  holds a descendant to loopback, samples for three seconds, and five cases pin the
  walk against a synthetic `/proc` under a new `native-listeners` key.
- **6** (this commit): the automation channel has the named-action table its own
  acceptance asked for - sixteen actions against the method and route that perform
  each - pinned by `tools/tests/test_automation_actions.py`, which fails when a row
  stops matching an arm the service dispatches. It is a document, not a resolver,
  and both rows say so.
- **5** (`c1f3459`): `run_local_shell_command`, `stderr_is_terminal` and
  `launch_gui_application` are deleted - 176 lines of the retired CLI's
  `-gui` launcher among them, which appended a debug log under `/tmp` - and the row
  says the requirement is not part of the product rather than asking for a test of
  a function nothing could reach.

- **7** (this commit): the merge's own Android run failed the restore-interruption
  watcher - `47480044404` reported `WATCHER_NOTHING` for a directory holding a
  published key. The watcher read its key baseline from inside the first stopped
  look, so a commit landing in that lookup was absorbed into "already there"; the
  baseline is now read before the first lookup, a genuinely dirty directory is
  `WATCHER_STALE`, and the cases that drove it with 0.1 s timers drive it by lookup
  count. The suite went from 257 s and a red to 17 s and green.

- **8** (this commit): the Windows automation harness's first run of its
  vault-setup half failed (`47480044437` at `add6ce9`) and the annotation carried
  only the exit code, because the step log is on a blob host. The harness now
  formats every refusal as the service's own status and payload, retries only
  `503 Configuration is busy; try again.` against a deadline, and points the next
  reader at the `status=`/`vault=` lines; five cases pin that, and the point they
  make - that a red run has to name its cause - is the one thing this branch could
  not do for that run.

- **9** (this commit): `incomplete-features-needing-development.md` no longer
  opens on a two-merge-old audit - it opens on `add6ce9`, the eleven older audits
  are a list, and §1 leads with the two current reds instead of `c2b47ce`.

- **10** (this commit): the "six unresolved key-session inline handlers" this pass
  had left open are none of them unresolved - they were read against `ui/src`
  instead of the two sources the page loads - and a case now pins all 235.

- **11** (this commit): the listener audit is now exercised against real sockets
  as well as a synthetic `/proc` - a real child on `0.0.0.0` fails the run, one on
  loopback is reported, a window with a second listener of its own is refused - and
  the first run of those cases found a defect: a peer that held the connection
  open without answering crashed `assert_no_reply` on a timeout instead of
  counting silence as silence. Three cases and the fix are in.

- **12** (this commit): having taught the refusal check that a held connection is
  silence, a case pins the other direction - a peer that *does* answer is still a
  failure - so the relaxation cannot quietly become a check that never fails.

## 5. What would move this the most

The Android verdict, by a wide margin: it is the only red in the retained
history, the fix is already merged, and the rows that describe the emulator
(`platform.android-share`, `transfer.presets`, `sessions.site-manager`,
`backup.full-export-import`) all read differently depending on the answer.

## 6. Documentation defects found at this baseline

- The three rows and the workflow comment in §1.1.
- The two rows in §1.2.
- `docs/incomplete-features-needing-development.md` had grown a stack of
  "current baseline after PR #N" paragraphs, the newest of which was the previous
  branch's own summary, so it opened on an audit from two merges back. Fixed on
  this branch (chunk 9): it opens on `add6ce9`, the eleven older audits are one
  list, and §1 says which reds are current instead of leading with `c2b47ce`.

## 6a. One finding of the previous pass does not hold

The scan that reported "six unresolved key-session inline handlers" in
`source/gui/web/index.html` compared them against `ui/src` alone. The page loads
two sources and no third: its own inline script and `key-session.js`. Against
those, all 235 inline handler names resolve, and
`tools/tests/test_gui_inline_handlers.py` now holds that - including a case for
the page gaining a `<script src>` the check does not read, which is the only way
the question could come back.

## Summary

Nothing tracked is missing-and-wanted. What is wrong at this baseline is
bookkeeping that has drifted from the tree - three rows and a workflow comment
about steps that now run, two rows about a report that already has a case - plus
one real coverage hole (`security.gui-api-token`'s process tree and live session)
and one dead surface the ledger still promises to test. The chunks above are
ordered to fix the drift first, because a wrong ledger costs the next reader more
than an untested helper.
