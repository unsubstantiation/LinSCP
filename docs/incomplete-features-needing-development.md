# Incomplete features and the development they need

**Current baseline after PR #194 (master `9ad7bfc`):**
[Audit of what is still incomplete at `9ad7bfc`](incomplete-feature-audit-9ad7bfc.md)
sorts the ledger's 47 gaps into ten development items, six blocking decisions,
evidence only this product's own runners could produce, and two deliberate
exclusions. The four automation interfaces now sit behind a local, authenticated
channel (`docs/automation-channel.md`) whose wrappers have not been executed. Its finding is that nothing tracked is missing-but-wanted: the work
that remains is concentrated in resumable recursive delete, upload resume and
provider-safe moves, and the highest-value change was the missing `pull_request`
compile gate rather than any feature - it has since been added
(`.github/workflows/pull-request-checks.yml`, read-only and secretless, with the
master-only pin narrowed to that one file and its absences pinned in turn). At that commit three of the five runs are
red and no artifact is built; the audit's §0 names the five failing cases and
their four causes. Every baseline below this line is historical.

**On this branch (`arena/d740c9ed-linscp`, after `5aadf51`):** five chunks of the
list below are done and the ledger moved with them. The automation harness now
sets the vault up through the PowerShell module and reads that state back through
the .NET client, so the channel proves an envelope and not only a socket - the
step that does it has not run yet, and both rows say so. The two dead suite
pointers the audit found are replaced with cases that exist, leaving ten entries
that still cite a suite no file in the tree backs. `transfer.curl-progress` is
verified: the Android job runs `npm --prefix ui test` in its own step, that step
passed at `5aadf51` (run 47466723249, job 145505248581) even though the job is
red further along, and the key had simply never been registered for the platform.
`platform.android-share` keeps one gap instead of two: the page used to go quiet
when the chooser opened, and now says the chooser is open, that the receiving app
reads the copies it was granted and may keep them, with a refusal saying nothing
about a chooser - both named cases in the `gui` suite. The remainder of that row
and of `gui.remote-delete` is a device or a real server, which is why they are
where the branch stopped.

The one red job had a cause that could be met without an emulator. The
DocumentsUI driver answered an application-not-responding dialog out of the same
45-poll budget it was waiting for the picker with, so a launcher ANR that kept
reappearing spent the whole window; `polls` and `answers` are separate budgets
now (45 picker screens, 90 answers), the run says which of the two ran out, and
the case that reproduces the job's shape - sixty launcher dialogs before the
picker appears - passes. Whether the emulator in the runner still starves is
something only its next run can say.

One more correction came out of the same afternoon: the Android job tests the whole workspace on
its host, and six suite keys were never registered for it - `service-terminal`,
`platform-signals`, `engine-xml`, `engine-dav-ascii`, `engine-ftp-ascii` and
`engine-conditional-resume`. They are cited now, which also falsifies a sentence this audit had
carried: the terminal row said the service bridge "does not run there at all". It runs; what it does
not do is hand the APK a phone's own PTY.

The gate added in chunk A has now decided a pull request: run 47476149969 on PR
#198 is green in 17m3s, with the workspace unit tests and the ledger plus
repo-state suites both passing on a fresh Ubuntu 24.04 runner. That is the thing
the audit said was missing - a branch compiled before it is merged rather than in
the master run that follows - and it is a verdict rather than a plan.

**Current baseline after PR #192:** [Audit and ordered chunks for `acfb38c`](incomplete-feature-audit-acfb38c.md).
Starts with enforced captured-upload session binding, then recovery workflows,
runtime acceptance, lock adoption and unfinished capability work. Earlier
schedules below are historical.

**Historical baseline after PR #191:** [Audit and chunks for `5e574c1`](incomplete-feature-audit-5e574c1.md)
prioritizes the observed first-upload S3 sidecar regression, then runtime
acceptance, reviewed locking and incomplete resume/move capabilities. Previous
schedules below are historical.

**Current baseline after PR #190:** [Audit and chunks for `3ac8283`](incomplete-feature-audit-3ac8283.md)
accounts for landed retry explanations and actual recovery/native acceptance.
Chunk one reports individual retry refusals. Older schedules below are historical.

**Current baseline after PR #189:** [Audit and chunks for `ac42a98`](incomplete-feature-audit-ac42a98.md)
accounts for landed recovery coverage and the diagnosed GTK selector correction.
Chunk one implements localized queue retry explanations. Older updates below
retain historical baseline context and are not the current schedule.

**Current baseline after PR #188:** [Audit and development chunks for `7c3d800`](incomplete-feature-audit-7c3d800.md)
accounts for merged retry eligibility and earlier recovery/chooser/APK work.
Chunk one adds stable retry-blocker diagnostics; older baseline updates below
are historical, not the current backlog.

**Current baseline after PR #187:** [Audit and development chunks for `ca3842d`](incomplete-feature-audit-ca3842d.md)
accounts for merged upload-refusal, store-crash and APK-handoff work. It separates
remaining code, runtime acceptance and optional scope; chunk one addresses queue
retry eligibility consistency. Earlier baseline updates below are historical.

**Current baseline after PR #186:** [Audit and development chunks for `1627f44`](incomplete-feature-audit-1627f44.md)
accounts for landed chooser/crash-fixture/evidence work and distinguishes remaining
implementation from runtime acceptance and optional scope. Chunk one starts with
a precise GUI upload-resume refusal; earlier branch updates below are historical.

**Current baseline after PR #185:** [Audit and development chunks for `4caeb73`](incomplete-feature-audit-4caeb73.md)
accounts for merged contracts/tooling and separates remaining implementation,
product decisions and runtime acceptance. It starts the named-case citation
inventory extension; earlier branch updates below remain historical.

**Current baseline after PR #184:** [Audit and development chunks for `57a45d3`](incomplete-feature-audit-57a45d3.md)
separates merged selective-import journaling from pending acceptance and starts
with a reproducible test-citation inventory. Older branch updates below are
historical, not the current implementation backlog.

**Post-PR #183 baseline:** [Audit and development chunks for `6077dff`](incomplete-feature-audit-6077dff.md)
separates merged work from remaining development and starts with legacy-import
cleanup visibility before the larger material-journaling project.

**Later review:** See the [2026-12-02 baseline review and development chunks](incomplete-feature-review-2026-12-02.md)
for current-source corrections, remaining limitations, a new S3 marker race
candidate, and separately attributed master CI failures. The historical status
updates below retain their original commit and branch context.

**Base commit:** `c2b47ce2dd02209f07ee9d287ed24cc6753e025d` (master, the merge of
PR #170). **Written:** 2026-11-20.

This is the current audit of what is unfinished and what kind of work each item
needs. It replaces the prioritization in
[incomplete-feature-audit-2026-11-20.md](incomplete-feature-audit-2026-11-20.md),
which is kept as a historical record of the tree before PR #168, and it reads
the row-by-row classifications in
[feature-development-triage.md](feature-development-triage.md) rather than
repeating them.

**Method.** Three sources, in this order of weight: the results master's own
workflows reported for `7c603a7` and for `c2b47ce` (read through the check-run
annotations, because Actions logs are not reachable from this environment); a
fresh read of the paths those results implicate; and the parity ledger's 47
non-verified rows. **No Rust was compiled or run to produce this document** —
there is no toolchain in the workspace it was written in — so every statement
about Rust behaviour is either a CI observation with a run id, or a reading of
source with a file and line. `python3 tools/check_upstream_parity.py`,
`tools/check_ci_test_execution.py`, `tools/check_repo_hygiene.py`,
`tools/check_shared_frontend.py`, `tools/check_platform_conversion.py`,
`tools/compile_translations.py --check`, `tools/build_unified_locales.py` and
`python3 -m unittest discover -s tools/tests` (292 passed, 12 skipped) all pass
at this commit; they are consistency and hygiene gates, not feature tests.

**Status since this audit was written.** The two P0 items in §1.1 are fixed on
branch `arena/faa925e8-linscp`, in test code only, and neither fix has been
compiled: there is still no Rust toolchain here, so CI is what will judge them.
The sealed-store case now asserts that the file *is* sealed, that neither secret
nor the reference appears in its bytes, and that the reference survives in the
text read back through the vault (`SessionStore::read_ini_text`, the idiom
`lib.rs:20831` already uses). The destination-guard case is split by platform:
the existing arm is `#[cfg(not(windows))]`, and a Windows arm provokes the guard
with a name the platform refuses (`ERROR_INVALID_NAME`, which is not `NotFound`)
and then records the `ENOTDIR` shape as the blind spot §1.1(b) describes,
asserting only that the copy fails, publishes nothing and leaves its source
alone. One assumption in that arm could not be checked here — that Windows
answers an invalid name with anything other than `NotFound` — and its assertion
message says what to do if that is wrong. The attribute count in §2 is the base
commit's; the split adds one, so this branch has 731.

**Status since those fixes merged.** They merged as `656179b` (PR #171), and the
first P1 item in §2 is implemented on branch `arena/8c708cc9-linscp`, in
`crates/linscp-service/src/queue.rs` alone and also uncompiled. Three of
`newer_only`'s four sites now refuse an item whose timestamps could not be
compared, naming the file, the side that failed and the operating system's
reason; the granted-folder download at `queue.rs:1288` keeps reading a refused
stat as a document that is not there, for the contract reason §2 gives. A
destination that is not there, a directory destination and a timestamp of zero
all still transfer, so an FTP server without `MDTM` and an S3 prefix are not
refused. Four cases in the queue worker's own test module cover the refusal, the
skip that still happens, the shapes that still transfer and the local copy's own
site, and no ledger suite can cite them; that branch has 736 test attributes. The
per-site decision, the six chunks that follow it, and what the second of them
found when it was implemented — §1.2's wait is `config_activity`, not the vault
I/O under the close's locks — are recorded in
[development chunks for this audit](incomplete-feature-development-chunks.md),
whose first section also records what the five runs for `656179b` said once they
finished: Windows, X2Go and backup portability green, and the two failures those
two cases were masking — §1.2's reconnect race and §1.3's scheme selection —
reproducing verbatim now that they are unmasked, while §1.4's Android release
DevTools socket did not reproduce at all.

**Status at `3729d1e` (master, the merge of PR #178).** §1 stays as it was
written: it is the record of what red CI said at `7c603a7`, `c2b47ce`,
`4629b65`, `7254497` and `6872e35`, and its wording is deliberately not updated
to today's tree. §2 is not that kind of record — it is the work list — so each of
its items now carries a status (**landed**, **open** or **unverified**) and its
numbers are re-derived from this tree rather than carried over from the base
commit: 811 Rust test cases in 91 files with 253 of them uncitable by a ledger
row (812 attributes; one in `cli_actions.rs` is mentioned in a comment, not
declared), 20 refusal literals for 17 distinct sentences whose four duplicate
groups are now five constants, and the ledger's own
47 non-verified capability rows. Every gate passes here — `check_upstream_parity`,
`check_ci_test_execution` ("All 9 crates with tests have a Debian step of their
own (740 test attributes)"), `check_repo_hygiene`, `check_shared_frontend`,
`check_platform_conversion`, `check_wayland_compatibility`,
`compile_translations --check` and `build_unified_locales` ("459 cli + 1797 gui
messages") — and `python3 -m unittest discover -s tools/tests` reports **312
tests, OK, 12 skipped**.

**Status at `27f5bfa` (master, the merge of PR #180).** Two docs-only merges
landed since: PR #179 at `ff5e3ff` refreshed this audit and the chunk file, and
PR #180 at `27f5bfa` re-measured the three readme files against the tree and
replaced the stale `1 GiB` conditional-upload limit in
[transfer-safety.md](transfer-safety.md) with the buffered-PUT/multipart switch
`s3.rs` actually implements. `gh api …/compare/3729d1e...27f5bfa` lists six
files, all of them documents, so every code-derived number above is unchanged by
construction; the gates and the 312-case suite were re-run at this commit
anyway and still pass. What the two commits did change is the run record: three
live suites refused on trees whose code is identical to `3729d1e`'s, each while
every other workflow of the same commit stayed green. That is §1.7, and it is
what chunk 8 schedules.

The rest of the document is an audit of `c2b47ce` and its wording stays that
way: it records what the runs said, not what this branch has since changed. The
one-row-per-item index of everything unfinished — the 47 ledger rows in three
groups, plus the eleven things no ledger row carries, ten of them open and one
closed by reading the tree — is the closing
index of
[development chunks for this audit](incomplete-feature-development-chunks.md).

**What "needs development" means here.** Section 1 is red CI: something is
broken or unproven today. Section 2 is code that has to be written or changed.
Section 3 is behaviour that exists and only lacks evidence. Section 4 is scope
somebody already decided against. Those are different work, and only the first
two are a backlog.

---

## 1. Master is red, and what each red step says

At `c2b47ce` **four of the five workflows are red** — Windows, Debian (both of
its jobs) and Android — and the fifth, X2Go KDrive integration, was **cancelled**
after 30m21s without reporting a verdict. At the previous master, `7c603a7`,
three were red for different reasons. Cross-OS backup portability passed at both
commits.

| Commit | Workflow | Result | Failing step |
| --- | --- | --- | --- |
| `7c603a7` | Debian build / Linux checks & unit tests | failure (run 46635063027) | Exercise live protocol integration tests |
| `7c603a7` | Debian build / Debian package (.deb) | failure (run 46635063027) | Build and smoke test a custom-prefix Make install |
| `7c603a7` | Android build / Signed Android release APK | failure (run 46635062964) | Exercise the WebView, Rust IPC and WebDAV transfers, then the signed APK |
| `7c603a7` | Windows build | success (run 46635063053) | — |
| `c2b47ce` | Windows build | **failure** (run 46793820607) | Run the Rust workspace unit tests |
| `c2b47ce` | Debian build / Linux checks & unit tests | **failure** (run 46793820600) | Exercise offline workspace unit tests |
| `c2b47ce` | Debian build / Debian package (.deb) | **failure** (run 46793820600) | Build the binary package |
| `c2b47ce` | Android build / Signed Android release APK | **failure** (run 46793820738) | Exercise the Rust workspace test suites |
| `c2b47ce` | Cross-OS backup portability | success (run 46793820772) | — |
| `c2b47ce` | X2Go KDrive integration | **cancelled** (run 46793820659) | no verdict: cancelled at 30m21s |
| `4629b65` | Windows build | success (run 46826014746) | — |
| `4629b65` | Cross-OS backup portability | success (run 46826014683) | — |
| `4629b65` | X2Go KDrive integration | success (run 46826014695) | — |
| `4629b65` | Debian build / Linux checks & unit tests | success (run 46826014708) | — |
| `4629b65` | Debian build / Debian package (.deb) | **failure** (run 46826014708) | 11 Smoke test the native window, then 18 Build and smoke test a custom-prefix CMake install |
| `4629b65` | Android build / Signed Android release APK | **failure** (run 46826014754) | 23 Exercise the WebView, Rust IPC and WebDAV transfers, then the signed APK |
| `7254497` | Windows build | success (run 46837217422) | — |
| `7254497` | Cross-OS backup portability | success (run 46837217732) | — |
| `7254497` | X2Go KDrive integration | success (run 46837217406) | — |
| `7254497` | Debian build / Linux checks & unit tests | **failure** (run 46837217409) | 7 Check GUI distribution, workflow triggers, and X2Go |
| `7254497` | Debian build / Debian package (.deb) | **failure** (run 46837217409) | 11 Smoke test the native window, silently; 18 the custom-prefix CMake install **passing** for the first time |
| `7254497` | Android build / Signed Android release APK | **failure** (run 46837217415) | 23 Exercise the WebView, Rust IPC and WebDAV transfers, then the signed APK |
| `6872e35` | Windows build | success (run 46847072265) | — |
| `6872e35` | Cross-OS backup portability | success (run 46847072158) | — |
| `6872e35` | X2Go KDrive integration | success (run 46847072183) | — |
| `6872e35` | Debian build / Linux checks & unit tests | success (run 46847073206) | 7 Check GUI distribution, workflow triggers, and X2Go — green again, so the runner-dependent case PR #177 removed was the cause |
| `6872e35` | Debian build / Debian package (.deb) | success (run 46847073206) | 11 the native window, 14 headless Weston, 17 the Make prefix and 18 the CMake prefix all green — the first run in which all four executed |
| `6872e35` | Android build / Signed Android release APK | **failure** (run 46847072484) | 23 the release launch check, on the same foreign row it refused at `7254497` |
| `3729d1e` | Windows build | success (run 46856498685) | — |
| `3729d1e` | Cross-OS backup portability | success (run 46856498815) | — |
| `3729d1e` | X2Go KDrive integration | success (run 46856498636) | — |
| `3729d1e` | Debian build / Linux checks & unit tests | success (run 46856498662) | 7 green for the second run, so the runner-dependent case #177 removed stays removed |
| `3729d1e` | Debian build / Debian package (.deb) | success (run 46856498662) | **all 21 steps**, with 11 the two-stage window claim, 14 the extracted Weston script and 17 both prefixes passing on their first run under `if: ${{ always() }}` |
| `3729d1e` | Android build / Signed Android release APK | success (run 46856498629) | 16 the library scan, publishing nine notices with `resolved wry 0.58.2` folded in at last; 23 the launch check on its foreign-row branch, passing without publishing anything |
| `ff5e3ff` | Windows build | success (run 46866201497) | — |
| `ff5e3ff` | Cross-OS backup portability | success (run 46866201476) | — |
| `ff5e3ff` | X2Go KDrive integration | **failure** (run 46866201732) | 5 Install a disposable KDrive fixture — timed out at 12 minutes with no output of its own |
| `ff5e3ff` | Debian build / Linux checks & unit tests | success (run 46866201580) | — |
| `ff5e3ff` | Debian build / Debian package (.deb) | success (run 46866201580) | — |
| `ff5e3ff` | Android build / Signed Android release APK | **failure** (run 46866201510) | 23 Exercise the WebView, Rust IPC and WebDAV transfers, then the signed APK — the launch check refused inside its socket census |
| `27f5bfa` | Windows build | success (run 46872928580) | — |
| `27f5bfa` | Cross-OS backup portability | success (run 46872928566) | — |
| `27f5bfa` | X2Go KDrive integration | success (run 46872928573) | — |
| `27f5bfa` | Debian build / Linux checks & unit tests | success (run 46872928604) | — |
| `27f5bfa` | Debian build / Debian package (.deb) | **failure** (run 46872928604) | 13 Exercise native session editing, backup, restore and rekey — the vault-lifecycle smoke timed out waiting for a file chooser to close |
| `27f5bfa` | Android build / Signed Android release APK | success (run 46872928557) | — |

At `4629b65` the `.deb` job's steps 12-17 were skipped behind step 11, so the Make
prefix's scheme smoke did not run and every scheme notice in §1.3 is the CMake
prefix's; step 18 ran anyway because it carries `if: ${{ always() }}`. The Android
job's sibling, `Android unsigned check`, was skipped. `f41d953`, the commit between
the two tables, is not listed here: its results are in the *Result* paragraphs of
§1.3 and §1.4, which quote them.

`3729d1e` is the first commit in this table with **all five workflows green**, and
the second consecutive run in which the `.deb` job executed every step. It is also
the first run in which a green step in this table published nothing about what it
decided: the launch check has no `::notice::` site at all, and the window and
Weston smokes keep theirs inside the dump they print when they refuse, so the only
annotations the whole `.deb` job produced were five from a step that was already
green (§1.6, and the chunk file's *Result at `3729d1e`*).

The two commits that follow keep neither property. `ff5e3ff` and `27f5bfa`
change only documents — six files between `3729d1e` and `27f5bfa`, none of them
compiled — and between them three live suites refused on code nobody changed,
each while every other workflow of the same commit stayed green. Nothing reran
them: manual dispatch and reruns are forbidden to this process, and no workflow
retries a failed step, so master stayed red from each refusal until the next
push exercised the suite again. That is §1.7.

### 1.1 Two cases PR #170 added: one fails on all four platforms, one only on Windows

`cargo test -p linscp-service --lib` reported **238 passed, 2 failed** on Windows
(job 143162766174), **244 passed, 1 failed** on Linux (job 143162768290) and on
Android (job 143162766541, 14 filtered out on both), and **258 passed, 1
failed** inside the Debian package build (job 143162768238). Both failures are
cases this repository gained in PR #170, whose body said plainly that nothing in
it had been compiled. The workspace itself built everywhere — every test binary
ran — so this is not a build break. One of the two is platform-independent and
is the reason four workflows are red; the other is Windows-only.

**(a) `tests::a_stored_session_can_be_pointed_at_a_vault_key_without_losing_its_secrets`
panicked at `crates/linscp-service/src/lib.rs:20305`,** which is

```rust
assert!(raw.contains(reference.as_str()), "{raw}");
```

The assertion demands that the `vaultkey://…` reference appear in the bytes of
`sessions.ini`. It cannot: when the vault is unlocked the whole file is sealed,
and two neighbouring cases already assert exactly that —
`lib.rs:20421` and `lib.rs:20830` both require the file to start with
`LSCP-SESSION-VAULT-1$` (`VAULT_STORE_PREFIX`,
`crates/linscp-engine/src/session_store.rs:10`). The panic message in the
annotation is that sealed blob, which is why a CI annotation now carries a
fixture's ciphertext.

This is a **bad assertion, not a product defect**, and CI has now confirmed the
platform-independence rather than leaving it inferred: the same case fails at the
same line on Windows, Linux, Android and inside the Debian package build. The two
assertions before it
(`!raw.contains("stored session password")`, `!raw.contains("stored key
passphrase")`) pass for the wrong reason — nothing plaintext is in a sealed file
— so they are vacuous as written. *Development:* assert the file **is** sealed
(the prefix), keep the reference assertion on the site the store loads (already
made at `lib.rs:20295`), and drop the raw-bytes containment check.

**(b) `queue::transfer_safety_tests::local_copy_refuses_a_destination_it_cannot_check`
panicked at `crates/linscp-service/src/queue.rs:2925`** with

```
Ask: Filesystem error: Cannot create a file when that file already exists. (os error 183)
```

The case provokes "a destination that cannot be checked" by putting a regular
file where a directory has to be (`blocker/target.txt`, `queue.rs:2914-2916`)
and requires the refusal `destination_state` produces for a non-`NotFound` stat
error (`queue.rs:2380-2392`). On Linux that stat is `ENOTDIR`; on Windows the
same shape answers `ERROR_PATH_NOT_FOUND`, which Rust maps to
`io::ErrorKind::NotFound`, so `destination_state` returns `Missing`, the guard
never fires, and the copy fails later with a raw OS message.

The case passed on Linux and on Android and failed only on Windows, which
confirms the diagnosis above instead of leaving it argued. Two consequences, and
the second is the one that matters:

- The case's stand-in is POSIX-only. A runner cannot be made to refuse a
  permission, so `ENOTDIR` stood in for "there but unreadable" — and that
  stand-in does not travel.
- **The guard's `Unknown` arm is unreachable for this shape on Windows.** The
  safety property still holds by accident (the copy fails, so a move never
  reaches the deletion of its source), but the user gets
  `Cannot create a file when that file already exists.` instead of an
  explanation, and any future caller that treats a failed copy as "nothing to
  do" would be one step from losing data. The narrower question — what Windows
  answers for a destination that exists but cannot be *read* — is unmeasured;
  `GetFileAttributesW` normally succeeds with only traversal rights, so that
  case probably reaches `Present` and is fine, but nobody has run it.

*Development:* provoke a non-`NotFound` stat error per platform (a Windows shape
that is not `ERROR_PATH_NOT_FOUND`, or a case that asserts the platform's own
answer), and record in the ledger's queue-destination rows that the refusal's
reachability differs by OS.

### 1.2 Linux at `7c603a7`: a close during a dial reports a timeout, not a cancellation

`tests::live_ftp_reconnect_close_race` failed; the other thirteen `live_` cases
passed (job 142599274155). The panic is at `lib.rs:17677` **as of `7c603a7`**
(line numbers moved at `c2b47ce`):

```
assertion failed: response.payload["error"].as_str().unwrap().contains("cancelled")
{"error":"Connection timed out after 30 seconds.","success":false}
```

The case parks an FTP dial at the login gate
(`LSCP_TEST_FTP_LOGIN_GATE`), closes the tab, releases the gate and requires the
reconnect to answer 400 `Connection was cancelled.` PR #169 added that
assertion and argued it could not fail: `connect_tab` re-reads
`pending_connections` under the state lock after the dial returns
(`lib.rs:1270`) and `handle_tabs_close` clears the reservation
(`lib.rs:7324`). Both are true in the source, so the observed reply means the
dial had already finished — by its own 30-second timeout (`lib.rs:1215-1217`) —
**before the close took effect**. The status assertion on the line above passed,
so this is the reconnect's own reply, not a dispatch error.

The leading candidate is visible in the close path: `handle_tabs_close` takes
`session_key_lock` and the `state` mutex (`lib.rs:7305-7306`), then performs
vault-backed file I/O — `auto_reconnect::load`/`save`, which call
`vault.read_protected_file` (`crates/linscp-service/src/auto_reconnect.rs:61-65`)
— and only **afterwards** removes the tab and the reservation
(`lib.rs:7322-7324`). If anything the parked dial holds is needed by that vault
call, the close waits for the dial's timeout, and the guarantee the case asserts
is exactly what the wait destroys. This is a hypothesis, not a finding: the
mechanism was not established, and the log that would establish it is not
reachable from here.

*Development:* make the cancellation independent of anything a dial holds —
clear the reservation (and the tab) before the vault and viewer work, or move
that work out of the locks — and add a case that measures the close's latency
while a dial is parked rather than only asserting the eventual reply. Until
then, the user-visible behaviour is: closing a tab that is still connecting can
take as long as the connection timeout, and the reason reported is a timeout
rather than the cancellation the user performed.

### 1.3 Debian packaging at `7c603a7`: the scheme handler is not selected

```
[make] the desktop selected '' for x-scheme-handler/sftp, not linscp.desktop
```

The failure is at `tools/desktop_uri_smoke.sh:99`, in the step at
`.github/workflows/debian-build.yml:328`. What makes it specific: every
assertion before it passed. `update-desktop-database` wrote a `mimeinfo.cache`
that lists `linscp.desktop` for the scheme (`:88-94`), and
`xdg-mime default linscp.desktop x-scheme-handler/sftp` exited 0 (`:95`) — it is
the **query** half that came back empty (`:97`). So the entry is installed and
discoverable, the default was accepted, and the desktop's own answer to "who
handles this scheme" is nothing. That points at the query path's environment
(which backend `xdg-mime` picks with no `XDG_CURRENT_DESKTOP`, whether `gio` is
present, where the default was written) rather than at the package.

Because the step exits non-zero, the **CMake twin at
`.github/workflows/debian-build.yml:341-355` has never executed in any
workflow.** Three ledger rows still say the prefix smokes "have not run in a
workflow yet" (`desktop.scheme-handlers`, `platform.make-linux`,
`platform.cmake-linux` in
[feature-development-triage.md](feature-development-triage.md)); as of
`7c603a7` the make one has run and failed, and the cmake one is still blocked
behind it.

*Development:* make the failure diagnosable from an annotation — print the
backend `xdg-mime` chose, whether `$XDG_CONFIG_HOME/mimeapps.list` was written
and what it says, and whether `gio mime x-scheme-handler/sftp` agrees — and
consider asserting on `mimeapps.list` plus `gio` rather than on `xdg-mime query`
alone. Then let the cmake step run even when the make step fails, so one
environment problem does not hide the other installer.

*Done in this branch:* the smoke prints its XDG homes, every `mimeapps.list` row
it can see, the query's own answer, `gio mime` and the cache row before it fails
(`tools/desktop_uri_smoke.sh:100-125`), and the cmake twin carries
`if: ${{ always() }}` (`.github/workflows/debian-build.yml:345-346`), so the next
run either passes or gives both prefixes a verdict. The assertion is still on
`xdg-mime query default`, so the evidence is now a report rather than a change of
claim: whichever half of the chain disagreed is in the log.

*Result at `f41d953`:* the cmake twin ran for the first time and produced the
identical failure, `[cmake] the desktop selected '' for x-scheme-handler/sftp`.
Two installers and two prefix trees, one sentence — so the cause is common to
both, which is this script's isolated XDG environment and the runner's
`xdg-mime`, not either installer. The evidence also had to move: a job log sits
on a blob host that a reader of the annotations cannot open, so the causes are
now `::notice::` lines on stdout (`tools/desktop_uri_smoke.sh:95-131`) rather
than stderr lines in a log nobody can read.

*Result at `4629b65`: the notices answered it, and the claim moves.* The CMake
prefix's smoke printed the whole chain before it failed (run 46826014708, step 18),
and the paths below are elided where the runner's own `mktemp` named them:

```
[cmake] /tmp/tmp.wLSE4T0b1s/mimeapps.list: x-scheme-handler/sftp=linscp.desktop
[cmake] /tmp/tmp.M7dBhnAuWe/custom prefix/share/applications/mimeinfo.cache: x-scheme-handler/sftp=linscp.desktop;
[cmake] gio mime x-scheme-handler/sftp -> Default application for “x-scheme-handler/sftp”: linscp.desktop
[cmake] xdg-mime query default x-scheme-handler/sftp -> ''
[cmake] XDG_DATA_DIRS=/tmp/tmp.M7dBhnAuWe/custom prefix/share
[cmake] /usr/share/applications/mimeapps.list: absent
```

(The `gio mime` notice also listed `Registered applications: linscp.desktop`, and
the two absent rows are `$XDG_DATA_HOME/applications/mimeapps.list` and the
system one.) So the registration the desktop reads names `linscp.desktop`, the
prefix's cache row is there, and `gio mime` — the resolver both deliveries go
through, since `gio open` asks the database rather than naming an entry — resolves
it. Exactly one witness disagreed, and the `XDG_DATA_DIRS` row says why that is
not a fact about the package: the smoke exported the prefix's `share` and nothing
else, so no `shared-mime-info` database was in the search path for `xdg-mime`'s
backend to consult. Four commits failed this step on the strength of that one
witness, and each failure skipped the rest of the `.deb` job.

The claim therefore moves to the two facts the delivery rests on — the row in
`$XDG_CONFIG_HOME/mimeapps.list`, and `gio mime`'s resolution of the scheme — and
`xdg-mime query default` becomes a notice printed beside them
(`tools/desktop_uri_smoke.sh:163-186`): a disagreement there is reported, not
fatal. `XDG_DATA_DIRS` keeps the system directories it used to drop (`:94`), and
`gio` is a required tool now that the claim rests on it (`:100`). Attribution is
unchanged and is still the hard half: the window has to belong to a process whose
`/proc/<pid>/exe` is the prefix's own executable.

Four cases in `tools/tests/test_desktop_uri_smoke.py` were rewritten to that
meaning — a registration that names another entry and a resolver that names
another entry both refuse, an empty or disagreeing query does not — and two more
cover a registration that exits 0 without writing the file and a missing `gio`.
The case this ledger cites by name,
`test_a_database_that_selects_something_else_is_not_the_claim`
(`docs/upstream-parity.json:4429`), kept its name and changed its meaning, so the
citation still points at a case that exists and now tests the resolver instead of
the query. What the move does not buy: it does not make a user's file manager or
session default pick the entry, and if the next run fails it will fail on
`gio mime` or on the window, with the same notices beside it.

*Result: both deliveries now confirm it.* The custom-prefix CMake install passed at
`7254497` (run 46837217409, step 18) — the first time that step had ever executed in
a run this audit could read, since it had been skipped behind the native-window
failure at every commit before it — and the custom-prefix Make install passed at
`6872e35` (run 46847073206, step 17), which had never executed at all. Four commits
of red on this check were the check's fault, and the scheme registration, the
resolver's answer and the delivery through `gio open` are now green on both prefix
paths, from a package install and from a per-user install. The `.deb` job as a whole
passed at `6872e35`, with steps 11, 14, 17 and 18 all green: the first run in which
all four of them ran.

### 1.4 Android at `7c603a7`: the release check convicts the wrong build

```
com.fairuniversal.linscp exposes a WebView DevTools socket in its release build
```

`tools/android_release_launch_check.sh:74` failed, at the check on `:73`, which
greps `/proc/net/unix` for `webview_devtools_remote_<pid>\b` using the release
process's own pid. The debuggable check on `:64-66` passed, so the installed
package is not debuggable.

Nothing in this tree can enable that socket in a release build:
`tools/prepare_android_project.py:189-190` injects
`if (BuildConfig.DEBUG) android.webkit.WebView.setWebContentsDebuggingEnabled(true)`,
`crates/linscp-tauri/Cargo.toml` enables no `devtools` feature for tauri or wry,
and no other `setWebContentsDebuggingEnabled` call exists in any `.kt`, `.java`
or `.rs` file. What the step's own ordering supplies instead is a confounder:
the same step runs `tools/android_emulator_smoke.sh` **twice** immediately
beforehand (`.github/workflows/android-build.yml:282-285`), and that script
opens `adb forward tcp:9222 localabstract:webview_devtools_remote_<pid>` at
`:67` and `:86` and **never removes it** — while its sibling
`tools/android_saf_smoke.sh:91` removes the same forward in an EXIT trap. A
forward adbd still holds, plus a pid freed by the smoke's final
`am force-stop` (`:392`) and reused by the freshly installed release process,
is enough to convict the release build of a socket the debug build opened.

*Development:* remove the forward in `android_emulator_smoke.sh` the way
`android_saf_smoke.sh` does, and attribute the socket to a live owner instead of
to a name — read `/proc/<pid>/fd` or re-check after `adb forward --remove-all`.
Until that is done, this step's verdict is not evidence about the shipped
artifact in either direction, and the older claim that the packaged Android app
is measured to own no listening socket while idle rests on the listener check
(`:80-83`), which is a different assertion.

*Done in this branch:* `cleanup()` removes the forward
(`tools/android_emulator_smoke.sh:16`), covering both of its opens (`:73`, `:92`);
the sibling's EXIT trap is now live because `tools/android_saf_smoke.sh` runs node
as a child instead of `exec`-ing the shell away (`:91`, `:96`); and the socket
check keeps each row it matched, reads its inode and names the processes holding
`socket:[inode]` in `/proc/<pid>/fd`
(`tools/android_release_launch_check.sh:73-89`). A release build is not
debuggable, so that scan can only read the fd tables the device permits, and the
report says "no fd table this shell may read" rather than claiming nobody owns the
socket. The next failure names an owner or names the limit of what it could see;
it cannot convict a pid on a name alone. Neither change has run on a device here.

*Result at `f41d953`, and the theory above is retired.* The check ran with the
forward removed and still found a row, and printed it:
`0000000000000000: 00000002 00000000 00010000 0001 01 76571
@webview_devtools_remote_11571`, with `inode 76571: held by no fd table this
shell may read`. An `adb forward` is a mapping adbd keeps and a connection it
makes on demand, so it cannot create a *listening* row named for a pid, and
removing both forwards changed nothing — the confounder named above does not
explain this. What the row does say is that it is abstract, that flags `00010000`
make it a listening `SOCK_STREAM` endpoint anything on the device can dial, and
that the pid in its name is the release process's own, since the grep is anchored
to it. The fd scan could not name an owner because `adb shell` runs as `shell` and
cannot readlink an app process's or adbd's fd table, which makes it inconclusive
by construction on a non-rooted device rather than merely empty.

Two rootless probes replace it, both after the listener check so that check still
sees a live process: force-stop the app and re-read `/proc/net/unix`, where a row
that goes with the process was the app's and a row that survives is a leftover
under a reused pid; and list every `webview_devtools_remote_<pid>` row on the
device with that pid's liveness. `tools/prepare_android_project.py:189-209` also
refuses a generated `MainActivity` whose `setWebContentsDebuggingEnabled` call has
no `BuildConfig.DEBUG` guard within three lines, quoting the lines — its own
injection is guarded but is skipped whenever the template already has the call, so
the template's form is what ships in the signed artifact and nothing had read it.
If the row is the release process's own, the shipped Android artifact exposes a
WebView DevTools socket and this is a product defect, not a CI artifact; the call
would be arriving from the generated Tauri Android project, which is not in the
tree.

*Result at `4629b65`: the row is the release process's own.* The survivor probe
ran for the first time and answered (run 46826014754, step 23):

```
the row went when com.fairuniversal.linscp (pid 11773) was force-stopped, so the
release process itself opened it: this is the app, not a leftover from the smoke
```

beside `0000000000000000: 00000002 00000000 00010000 0001 01 77427
@webview_devtools_remote_11773`, `inode 77427: listening, so anything on the
device can connect to it; held by no fd table this shell may read`, and a second
row on the device — `pid 1552 is alive: … 23716 @webview_devtools_remote_1552` —
whose owner the report could not name. The confounder theory above is dead twice
over: the forward was removed at `f41d953` and the row still appeared, and now the
row died with the process. So the signed release APK exposes a WebView inspection
socket while it runs, and that is a product defect, not a CI artifact.

What the dependency graph says about how, read against the upstream sources:

* `tauri-runtime-wry` asks wry for devtools only under
  `#[cfg(any(debug_assertions, feature = "devtools"))]`, and the value it would
  pass is `webview_attributes.devtools.unwrap_or(true)`
  (`crates/tauri-runtime-wry/src/lib.rs:5482-5484`);
* wry's Android call to `setWebContentsDebuggingEnabled` sits behind the same cfg
  (`wry/src/android/main_pipe.rs`);
* neither crate turns it on by default — wry's is `default = ["os-webview", "x11"]`
  with `devtools = []` opt-in (`wry/Cargo.toml:27-29`), and `devtools` is not in
  tauri's `default` list (`crates/tauri/Cargo.toml:185-217`);
* this repository enables no `devtools` feature anywhere
  (`crates/linscp-tauri/Cargo.toml:31` is `features = ["image-png"]`), sets no
  `[profile.*]` override in the workspace, and has no `.cargo/config.toml`;
* and tauri's CLI packs the library from the profile directory it built, which is
  `release` for a build without `--debug`
  (`crates/tauri-cli/src/interface/rust.rs:1341-1352`).

Under those revisions a release-profile library cannot compile that call in, and
the Kotlin side is guarded (`tools/prepare_android_project.py:189-209`) while the
package is not debuggable (`run-as` fails and the APK's badging carries no
`application-debuggable`). So one of two things is true, and this workspace can
decide neither: the library inside the signed APK is not a release-profile build,
or the wry the job resolved is not the revision read here. The second is live
precisely because no `Cargo.lock` is tracked — `tauri = "2.1"` resolves at build
time, and tauri-v2.1.0 pinned wry `0.47` while the newest tauri 2.x pins wry
`0.58.2`, so "the revision read here" is not a fact about any run.

Both are now reported by the build step instead of being argued about.
`.github/workflows/android-build.yml:269-293` prints a sha256 prefix and a size
for every library the build packaged into `jniLibs`, every `liblinscp_tauri.so`
inside every APK it produced, and every `liblinscp_tauri.so` under `target/`, so
"the APK's library is the release one" becomes a digest comparison rather than an
inference from a directory name; and it prints the resolved `tauri`,
`tauri-runtime-wry` and `wry` versions out of the `Cargo.lock` that build
generates but the repository does not keep. On the device side,
`tools/android_release_launch_check.sh:116` and `:120` now name the process behind
every socket row it lists, which is what pid 1552 lacked, and `:129-134` reports
`ro.debuggable`, `/data/local/tmp/webview-command-line`,
`/data/local/tmp/chrome-command-line` and the WebView provider — the ways an image
could enable debugging for any app on it, which is the alternative to this build
enabling it for itself.

*Result at `7254497`: both probes ran, and the artifact is not the source.* The
build step identified the library the signed APK carries, and the digest is one
value in all three places — so the release APK ships the release-profile library and
the stale-debug-library candidate is dead:

```
packaged gen/android/app/src/main/jniLibs/x86_64/liblinscp_tauri.so: ee76d4e0542e6f63 44755240 bytes
app-universal-release.apk packs lib/x86_64/liblinscp_tauri.so:      ee76d4e0542e6f63 44755240 bytes
built ../../target/x86_64-linux-android/release/liblinscp_tauri.so: ee76d4e0542e6f63 44755240 bytes
packaged gen/android/app/src/main/jniLibs/arm64-v8a/liblinscp_tauri.so: 47a6dab9b69a7cbc 44059168 bytes
app-universal-release.apk packs lib/arm64-v8a/liblinscp_tauri.so:       47a6dab9b69a7cbc 44059168 bytes
built ../../target/aarch64-linux-android/release/liblinscp_tauri.so:    47a6dab9b69a7cbc 44059168 bytes
resolved tauri 2.13.0
resolved tauri-runtime-wry 2.13.0
```

No `debug` library appears anywhere under `target/`. The resolved `wry` line is
missing from that set for a reason worth recording separately: a step publishes at
most ten annotations of a level, this probe emitted eleven, and GitHub dropped one —
the one the whole reading turns on. `tauri-v2.13.0`'s `tauri-runtime-wry` requires
wry `0.58.2`, and at that tag the Android call is behind
`#[cfg(any(debug_assertions, feature = "devtools"))]` exactly as at the default
branch, so the gap is closed by reading the tag rather than by the run.

The device side answered too, and it is the other half of the verdict:

```
ro.debuggable: 1
/data/local/tmp/webview-command-line: absent
/data/local/tmp/chrome-command-line: absent
pid 1526 (com.google.android.googlequicksearchbox:search) is alive: … 20897 @webview_devtools_remote_1526
0000000000000000: 00000002 00000000 00010000 0001 01 81646 @webview_devtools_remote_12121
the row went when com.fairuniversal.linscp (pid 12121) was force-stopped, so the release
process itself opened it: this is the app, not a leftover from the smoke
```

A Google-signed system process that nobody built with debugging in mind holds the
same kind of row on the same device, on an image whose `ro.debuggable` is 1, with
neither command-line file present. So on this image a process that hosts a WebView
gets such a socket whether its own code asked for it or not. The attribution the
survivor probe produced is still true — the row was this process's, and it died with
it — and it still does not say this *code* opened it: the package is not debuggable
(`run-as` fails, no `application-debuggable` in the badging), the library it runs is
the release-profile one, and that library cannot contain the call. Convicting the
artifact of the image's behaviour is the same mistake §1.3 retired, one layer down: a
real observation attributed to the wrong cause, failing a job for four commits.

Two changes follow. The launch check counts the other live processes holding such a
row (`tools/android_release_launch_check.sh:115-131`) and, when there is one, reports
the image's behaviour and names the process instead of convicting this build; when
this build is the only process on the device with such a row it refuses as before,
because then nothing else explains it (`:202-215`). The success sentence no longer
claims there was no socket in that case — it says which of the two it found. And the
artifact-side question moves to where it can be decided without a device: the build
step scans every library it packages, and every one cargo built for release, for
`setWebContentsDebuggingEnabled`, and **refuses the build** when a release library
carries it, because wry reaches the call through JNI by name and the string is in the
binary exactly when the call is compiled in
(`.github/workflows/android-build.yml:299-365`). A debug-profile library is expected
to carry it — the WebView smoke drives the page through that socket — so one is
reported as the control that makes `no` in the release rows mean something, and none
of them can be an offender.

*The same run at `6872e35` repeated all of it.* A different emulator instance, a
different pid, and the same foreign row: pid 1528, again
`com.google.android.googlequicksearchbox:search`, again alive, again
`ro.debuggable: 1` with both `/data/local/tmp/*-command-line` files absent and the
provider line truncated to its heading. So the retraction below rests on a
reproducible property of this image and not on one observation, and the annotation
cap repeated too: ten notices published, `resolved wry` dropped again, because the
loop that printed it ran last.

One thing those two runs also settled is what a digest here is. The library bytes
differ between them — `ee76d4e0542e6f63` at `7254497` and `e3becdc7db4717d3` at
`6872e35` for x86_64, `47a6dab9b69a7cbc` and `e3bfc54d7bd747c4` for arm64-v8a — at
**identical sizes**, and no Rust source changed between the two commits. The reason
is in this repository: `ui/scripts/build.mjs:15-24` stamps the frontend with a
minute-precision AKST build version and `:151` writes it into the bundle as
`window.LinSCPBuildVersion`, and Tauri embeds that bundle in the library. The stamp
honours `SOURCE_DATE_EPOCH`, which neither build workflow sets. So a digest is an
identity **within** one run — which is exactly how the three-way comparison above
uses it, and why it retired the stale-debug-library candidate — and never across
two, and "two runs of one commit resolve the same dependency graph" cannot be tested
by comparing artifacts at all. Exporting `SOURCE_DATE_EPOCH` in the Android and
Debian build steps is the cheap fix, and the mechanism that would honour it already
ships.

What is still not proven: that a user-build image (`ro.debuggable=0`) shows no such
socket for this app, which is the confirming run and needs a `google_apis_playstore`
target rather than `google_apis` — on this branch a third Android job, `user-build`,
boots that image and drives the signed job's own uploaded APK through the same
check, so the run is scheduled and still unobserved; the resolved wry version as a fact of the run
rather than of the tag read here, which the next run reports now that the probe fits
inside the annotation budget; and that the foreign process the discriminator names is
itself not debuggable, which the check reports by name rather than tests — a reader
gets `com.google.android.googlequicksearchbox:search`, not a proof about it. What
closes that last gap is the artifact-side refusal in the build step: a release library
that can make the call cannot ship, whatever any image does. This workspace has no
Rust toolchain, no adb and no emulator, so nothing above was reproduced locally — the
digests, the versions and the device rows are quoted from run 46837217415's own
annotations.

### 1.5 What `c2b47ce` has now proven, and what is still unproven

Cross-OS backup portability passed at `c2b47ce` (run 46793820772). That
workflow runs three targeted cases
(`.github/workflows/backup-portability.yml:29`, `:32`, `:71`), which build
`linscp-engine --lib` and `linscp-service --lib` **as test targets**. So the
code PR #170 merged does compile, including `queue.rs`'s 14 cases and
`vault_material.rs`'s four, and the non-test bodies of `terminal.rs`'s
`LostRecord` channel and `s3.rs`'s sidecar mirroring compiled as dependencies.

The Windows job answered the question PR #170 could not. Its single `cargo test`
invocation built and ran every target in order — `linscp-crypto`, `linscp-engine`
and its six integration tests, `linscp-i18n`, **`linscp-platform`'s lib tests and
`signal_handling.rs`**, **`linscp-proto`'s lib tests and its five integration
tests including `webdav_and_s3.rs`** — and the only binary that failed was the
last one, `linscp-service --lib`. Cargo stops at the first failing test binary,
so everything before it passed: PR #170's new platform and proto cases compile
and pass on Windows, including `lost_record_tests`
(`crates/linscp-platform/src/terminal.rs:1610`), the S3 sidecar case
(`crates/linscp-proto/src/s3.rs:2645`) and the `#[derive(Debug)]` the same PR had
to add to `UnappliedAttribute`. None of the three carries a `cfg` gate, so this
is a run, not a compile-out.

The same holds on the other two platforms, by the shape of their steps rather
than by a quoted result. Linux runs the eight crates as one command and the
service crate as the next under `set -euo pipefail`
(`.github/workflows/debian-build.yml:86-88`); Android runs `linscp-platform`,
`-proto`, `-engine`, `-terminal` and then `-service` as five separate commands
(`android-build.yml:203-207`), and GitHub's default `bash -e` stops a step at the
first one that fails. Every reported failure on both is `-p linscp-service
--lib`, so the platform and proto runs before them passed there too.

What no finished run has shown: `linscp-service`'s **live** cases, which the
offline steps skip and the Debian live step never reached (§1.2); and whatever
`cargo test --workspace --all-targets` inside the package build
(`debian/rules:14`) would have run after the case that stopped it.

**One failing case is currently hiding three known-red checks.** The Debian
package build runs the whole workspace's tests inside `debian/rules binary`
(`debian/rules:14`), so the sealed-store assertion took the package build with it —
`dpkg-buildpackage: error: debian/rules binary subprocess returned exit status 2`
— and the job never reached the scheme-handler smoke at
`.github/workflows/debian-build.yml:328`. The Linux checks job failed at the
offline step (`:84`) and never reached the live protocol step (`:104`) where
`live_ftp_reconnect_close_race` failed at `7c603a7`. The Android job failed at
its workspace test step (`android-build.yml:201`) and never reached the emulator
and release step (`:274`) where the DevTools socket failed. So §1.2, §1.3 and
§1.4 describe `7c603a7`, and at `c2b47ce` all three are **unmeasured** — not
fixed. Fixing the one assertion in §1.1(a) is what makes them visible again, and
until it is fixed this repository has no signal on any of them.

One structural risk in that step is worth recording now: line 87 runs eight
crates (`linscp-platform`, `-types`, `-i18n`, `-crypto`, `-proto`, `-engine`,
`-terminal`, `-tauri`) with cargo's **default parallelism**, while line 88 runs
`linscp-service` with `--test-threads=1`. The reporting channels PR #170 and its
predecessors added are process-global slots (`LOST_RECORDS` and
`UNAPPLIED_ATTRIBUTES` in `crates/linscp-platform/src/terminal.rs`,
`UNWIPED_MATERIAL` in `crates/linscp-engine/src/vault_material.rs`). Today each
slot has exactly one case, so parallelism is survivable; a second case per slot
in any of those eight crates will be a race that only CI can show.

### 1.6 Debian at `4629b65`: the native window smoke timed out and said nothing

```
[failure] the LinSCP window did not open within 120 seconds
```

`.github/workflows/debian-build.yml:192` failed at `4629b65` (run 46826014708)
after passing at `f41d953`, in a commit that changed nothing it runs. The step has
always printed the application's process state, the window list, `/proc/meminfo`
and the last 200 lines of the application's own log when it times out — to stderr,
into `native-smoke.log`, which the step then cats. That is the log, and the log
lives on a blob host a reader of the annotations cannot open, so what arrived was
one line: enough to know the window never appeared, and nothing to separate an
application that was still starting from one that had hung, a runner out of memory
from a window that was mapped but never named. Steps 12-17 were skipped behind it,
which is why the Make prefix's scheme smoke has no verdict at this commit (§1.3).

The four facts are now notices beside the error
(`.github/workflows/debian-build.yml:242-245`), each flattened to one line with its
`%` escaped, because a workflow command is parsed to the end of its line: the
process's state, RSS, elapsed time and command line; every window on the display;
`MemTotal` and `MemAvailable`; and the last 25 lines of `gui.log`. The long tail
stays in the log, where it is useless but free.
`test_the_debian_smokes_report_which_of_their_causes_happened` in
`tools/tests/test_desktop_uri_smoke.py` pins the four notices and the escaping, on
the argument that a diagnostic nobody can read is the same as one never printed.

Nothing here explains the timeout. This workspace has no `xvfb-run`, no `openbox`
and no `xdotool`, so it cannot be reproduced, and WebKit's behaviour on a shared
runner is the likeliest variable — one that a single pass and a single failure
cannot characterise. What the change buys is that the next one is answerable: it
will say whether the process was alive, how much memory the runner had left, what
was on the display, and what the application had printed before it stopped
appearing.

*Result at `7254497`: it failed again and said nothing.* Steps 1-10 passed, step 11
failed, and the run's entire annotation was `Process completed with exit code 1` —
so the four notices never ran, and the failure came through one of the paths that
emit no workflow command: openbox exiting, openbox never managing the screen,
`xvfb-run` itself failing, or the listener check refusing after a window did open.
All four write into `native-smoke.log`, which is not an artifact. The whole step
therefore runs through `tools/run_cargo_ci.py`
(`.github/workflows/debian-build.yml:226`), the channel every cargo and unittest line
in these workflows already uses, which carries whatever the step printed out as an
annotation and preserves its exit code.

*And the `4629b65` sentence was not supported by its own dump.* Read beside the new
annotations, that run reported `the LinSCP window did not open within 120 seconds`
and then listed a window named `LinSCP` — with the application alive at 176 MB RSS
after the full poll, and a second window named `linscp-gui`, which is GTK's default
title, the program name. The dump cannot contradict the verdict and cannot support it
either, because it was taken with `xdotool search --name ''`: no visibility
condition, no pid condition, and names only. It was a strictly wider set than the poll
considered, and a name is neither an owner nor a map state. The poll was worse than
uninformative — it was `xdotool search --onlyvisible --pid "$app" --name "^LinSCP"`,
and xdotool combines its tests with OR unless `--all` is given (`cmd_search.c` sets
`require` to `SEARCH_ANY`), so any viewable window called LinSCP satisfied it whoever
owned it, while the listener check that follows audits the application's pid. xdotool
also documents `--pid` as not supported by all X11 applications, which that search
absorbed silently.

The claim is two stages now: a viewable window belonging to this process, then that
window's title — a viewable window of this process that never took the title from
`tauri.conf.json` opened and did not load its page, which is a different failure from
no window and gets its own sentence. Every window in the dump carries its id, its pid
or `no _NET_WM_PID`, its `Map State` from `xwininfo` and its name, and a refusal also
reports the viewable windows named LinSCP with their pids, which is the case the old
search accepted (`:246-330`).

*At `6872e35` the same step passed.* Three commits, three different outcomes for a
step whose inputs did not change: failed at `4629b65` naming the 120-second timeout,
failed at `7254497` naming nothing, passed at `6872e35` — so the timeout is
intermittent, and an intermittent timeout in a step that cannot say what it saw is
the worst of the combinations available: it invites a retry rather than a fix. That
is the argument for the dump carrying a pid, a map state and a title per window
rather than a name per window, and for the wrapper carrying the paths that emit no
command. The pass also ran steps 12-20 for the first time in these three commits,
including the headless-Weston step and the Make prefix twin below — and all four of
them passed, so the whole `.deb` job was green for the first time in these three
commits. That is the baseline the restructured versions have to reproduce: the
Weston step had never produced a verdict in any run this audit could read, and its
four exits carried no workflow command, so a pass is the only evidence there was
that the inline body worked at all.

Two more steps in this job had the same defect. The headless-Weston step had four
`exit 1` paths and no workflow command on any of them, and it has been skipped in
every run since `4629b65`, so it has never produced a verdict: it is
`tools/desktop_wayland_smoke.sh` now, run through the same wrapper, with each refusal
naming itself and the three requests that make a toplevel a window — `set_title`,
`ack_configure`, `commit` — counted so a timeout says which never arrived
(`debian-build.yml:355-365`). And the custom-prefix Make install, which §1.3 records as skipped
behind this step, gets the `if: ${{ always() }}` its CMake twin already had
(`:397-398`): a skipped smoke is no evidence either way, and at `7254497` the scheme
fix was confirmed for one prefix and unverified for the other.

*At `3729d1e` all three ran and passed* (run `46856498662`, job `143374331831`;
all 21 steps of the job succeeded). The two-stage claim therefore passed on its
first run, the extracted Weston script reproduced the pass its inline body had
produced once at `6872e35`, and both prefix smokes reported from one commit — which
is what making 17 unconditional was for. One caveat belongs beside that, because it
is the same defect on the other branch: a pass here publishes nothing. This step's
five notice sites (`debian-build.yml:271-275`) and the Weston script's five
(`tools/desktop_wayland_smoke.sh:49-53`) all sit inside the dump each prints when it
refuses, and `tools/run_cargo_ci.py` annotates only a nonzero exit, so the run's only
five `.deb` notices came from step 13's vault-lifecycle script. Nothing in the
annotations says whether the window the claim accepted carried a `_NET_WM_PID` at
all, or which of the three Wayland requests arrived first — the two facts these
restructurings were built to surface.

---

### 1.7 Two docs-only commits, three live-suite refusals

Between `3729d1e` and `27f5bfa` the tree changed only in documents: PR #179 at
`ff5e3ff` refreshed this file and the chunk file, and PR #180 at `27f5bfa`
rewrote the three readme files and corrected one stale sentence in
[transfer-safety.md](transfer-safety.md). The compare lists six files and none
of them compiles. Three live suites nevertheless refused, and in every one of
the three cases the same suite passed at the commit before or the commit after,
on the same code.

**X2Go at `ff5e3ff`** (run 46866201732, job 143408123694) died in step 5,
*Install a disposable KDrive fixture*, and its only annotation is the runner's
own: "The action 'Install a disposable KDrive fixture' has timed out after 12
minutes." The workflow passed at `3729d1e` and passed again at `27f5bfa`, so
what hung was the fixture's installation on one runner, not the integration. A
step that can hang for twelve minutes and then say only that it hung is also a
D10-shaped hole: the annotation names the step, not the command inside it.

**Android at `ff5e3ff`** (run 46866201510, job 143408122725) failed step 23
inside `tools/android_release_launch_check.sh`, whose output the failure
annotation carries as far as the socket census: the release process's row
`@webview_devtools_remote_12320` listening, "held by no fd table this shell may
read", then "every WebView DevTools socket on the device right now:" and nothing
the annotation preserves beyond it. The script has exactly two refusals after
that census — the row surviving the app's own force-stop, which makes it a
leftover named for a reused pid, or the row dying with the app while no other
live process holds one, which leaves nothing but this build to explain it — and
both are facts about the emulator's moment, not about the artifact: the same
script on the same artifact passed at `3729d1e` on the foreign-row branch and
passed again at `27f5bfa`. Which branch refused is not recoverable, because job
logs are not reachable through the API. This is the second time the socket
verdict has flipped with no code change — the first retraction is §1.4's — and
D3's outstanding run on a user-build image is what would retire the question
instead of leaving it to the emulator's pid table.

**Debian at `27f5bfa`** (run 46872928604, job 143431549709) failed step 13,
*Exercise native session editing, backup, restore and rekey*, at
`tools/desktop_vault_lifecycle_smoke.py:126`: the wait for the file chooser to
close raised its timeout, and the notice published with the refusal dumps a tree
in which the chooser is still open — `file chooser:Select File … push
button:Cancel | push button:Open` — just after "Saved encrypted backup through
native GUI". The same step was green in the previous commit's run, and in this
very run the sibling job passed the gates and the 312-case suite, so the refusal
is the chooser's timing under Weston, one budget wide. Unlike the other two it
at least said what it saw — but only because a refusal dumps; its passes still
say nothing (D10).

Three refusals, three suites, one shared shape: each waits on something a hosted
runner schedules — a package mirror, an emulator's pid table, a compositor's
event loop — with a fixed budget and no second attempt, and two of the three
publish almost nothing when they refuse. That is the whole of chunk 8.

## 2. Features that need code

Ordered by what a user loses today. Items marked **(ledger)** are rows whose own
triage already says development, not just evidence.

Each heading now carries a status. **Landed** means the code is in master and the
entry stays as the record of the decision it asked for; **open** means the work
is still to do; **unverified** means the code is in master but nothing this
workspace can run has exercised it. A one-row-per-item index of everything
unfinished — including the 47 ledger rows this section does not repeat — is the
chunk file's closing index, and its counts come from
`tools/check_upstream_parity.py`.

### P0 — the two red cases PR #170 added (§1.1) — **landed at `656179b`**

Both fixes were inside test code and both were small, and they were the only
thing standing between this repository and a readable CI signal:

- the sealed-store assertion (`lib.rs:20305`) failed on **all four platforms** and
  took the `.deb` build with it, because `debian/rules binary` runs the
  workspace tests;
- the destination-guard case (`queue.rs:2925`) failed **only on Windows**, because
  its `ENOTDIR` stand-in is `NotFound` there.

PR #171 landed both. Windows went green on the first run after it (run
`46801025045`, chunk file's run table) and no workflow has been red for a
compilation or an assertion since, which is what unmasked the three checks in
§1.2, §1.3 and §1.4 and let each of them be diagnosed in turn.

### P0 — cancellation of an in-flight dial (§1.2) — **landed at `9d2c62f`**

A user who closed a tab that was still connecting waited out the connection
timeout and was told it timed out. PR #172 gave each tab its own `Arc<Notify>`
in `InnerState.dial_cancels`, made the parked dial a `biased select!` with a
`DialCancellation` drop guard, and had the cancel arm answer
`api_error(400, …)` instead of a timeout — the guarantee PR #169 wrote into the
case, which the product did not meet until then. One trade-off is pinned in the
code and stays visible: a close refused with 503 cancels a dial that never got
room, and `cancel_dial` early-returns unless the dial is still pending **and**
the tab has no remote edit open (409 otherwise).

*Since:* the live case is green in the checks job's live step in every run that
reached it after the fix — `46826014708`, `46847073206`, `46856498662`,
`46866201580`, `46872928604` — and the offline timing case
`tabs_close_does_not_wait_for_a_parked_dial` runs in the service suite of every
run at all; `7254497` is the only run that never reached the live step, having
stopped at step 7 for an unrelated reason.

### P1 — `newer_only` stops filtering when a timestamp cannot be read — **landed at `9d2c62f`, typed at `ff34541`**

Four sites implement "only transfer if newer" as
`if let (Ok(src), Ok(dst)) = (stat, stat) { compare }` — so when **either** stat
fails, the comparison is skipped and the file transfers anyway:

| Site | Path | Both sides |
| --- | --- | --- |
| `queue.rs:414` | local → remote, ASCII-converting upload | `stat_extended` + `session.stat` |
| `queue.rs:1288` | remote → Android granted folder | `local_fs.stat` |
| `queue.rs:1338` | remote → OS path with ASCII staging | `stat_extended` |
| `queue.rs:1981` | local → local recursive copy | `stat_extended` twice |

A user who asked for "newer files only" silently got "every file", which on a
large tree is a transfer they did not authorize and, on a metered link, a cost.
This is the same class PR #170 spent six commits on — a discarded result that
decides what an operation does — and the fix pattern was already in the tree:
`DestinationState::Unknown(reason)` at `queue.rs:2374-2392` refuses, and the
reporting slots in `terminal.rs` and `vault_material.rs` say what could not be
checked.

*The decision this entry asked for, as PR #172 made it:* an unreadable timestamp
means **refuse the item and say which side could not be read**. `NewerSide`
(`queue.rs:2439`) carries `Mtime(secs)`, `NotComparable` and `Unreadable(reason)`;
`newer_only_decision` (`queue.rs:2523-2535`) returns `Refuse` for an unreadable
side, `Transfer` for a side whose mtime is absent or zero, and otherwise compares
— read per side by `newer_only_local_destination` (`queue.rs:2478`) and
`newer_only_remote_destination` (`queue.rs:2499`), so the three OS-path sites
(`queue.rs:417`, `:1350`, `:2000`) now answer
`Cannot check whether '<name>' is newer than its destination: <reason>`
(`unchecked_newer_only`, `queue.rs:2537`). The wrinkle the entry predicted is
real and was resolved the other way on purpose: the granted-folder site
(`queue.rs:1288-1304`) stays **permissive** on a refused read, because the
bridge answers a document that is not there and one it cannot read identically,
so refusing would fail the first download into every folder that has nothing in
it yet. That trade-off is written in a comment at the site rather than in a
ledger row, and it is the one place where "only if newer" can still transfer a
file it could not compare. *Unverified:* no toolchain here, so the four sites and
their cases have been compiled and run only by CI.

*After the audit refresh (`0f42bca`):* the upload site is now executed rather
than read. `ascii_upload_with_newer_only_reaches_the_remote_site` (in
`mod transfer_safety_tests`) drives `upload_staged_or_binary_file` against a new
`StatOnlySession` double — `stat` answers from a preset, the other fourteen
required trait methods panic — through both an unreadable remote timestamp
(refusal, naming the leaf and the protocol's reason) and a destination newer
than the source (skip, with the double's `upload` panicking if a byte moves).
The download site's arm (`:1350`) stays a reading of the source: it sits inline
inside `execute_task`, so reaching it would mean building the queue's task
harness rather than writing a case. The Windows-arm bet this entry's split case
repeated is confirmed six times over: every Windows run from `ff34541` through
`27f5bfa` (46826014746, 46837217422, 46847072265, 46856498685, 46866201497,
46872928580) ran the workspace suite that contains it.

### P1 — a shipped conflict pre-flight with no production caller **(decision; the `Ask` dialogue it was written for now exists, the multi-select list is still unwired)**

`check_local_conflicts_and_overlap` (`queue.rs:1678`) and its `LocalConflictError`
(`queue.rs:59`) are called from exactly two places, `queue.rs:2942` and
`queue.rs:2994`, and both are inside `mod transfer_safety_tests`
(`queue.rs:2722`). The function checks a destination for conflicts and overlap
before a transfer and returns a structured error the UI could ask a question
from. Nothing in the product calls it: the live guards are the per-item
`destination_state` / `local_destination_state` checks PR #170 added
(`queue.rs:2380`, `queue.rs:1759`). *Development:* either wire it into the queue
as the pre-flight the `Ask` policy is supposed to raise a dialogue from, or
delete it and keep the per-item guards as the only answer. Leaving a tested
function that no caller reaches means its tests keep passing while the behaviour
they describe does not happen.

*On this branch:* wired where the queue's shape allows, and the part that cannot
be wired is stated rather than forced. `QueueJob::LocalCopyOrMove` carries one
source and that source's full destination path, while
`check_local_conflicts_and_overlap` takes many sources and one destination
*directory*; calling it at the item site with that path would make it join the
source's name onto a file and ask about a location nothing writes to, which
under `Ask` refuses a legitimate `merge_directories` copy whose destination tree
already holds an entry named like the source. Its two shape-independent
decisions are therefore extracted into `local_directory_into_itself` and
`canonical_write_root`, shared by the pre-flight and by
`execute_local_item_with_flags`, and the item path now refuses before the first
byte moves: a source that would land on itself, which an `Overwrite` copy would
truncate in place, and a directory copied or moved into itself or one of its own
subdirectories — the hazard only this check saw, which
`local_copy_recursive_with_flags` has no guard against and would have followed
into its own output until cancelled. The conflict list stays in the pre-flight
and still has no production caller, because existence is already answered for a
single item by `local_destination_state` in all five policy arms; a multi-select
local transfer into a folder would give the list its shape.

The `Ask` dialogue the error type was written around now exists, in the shape
the queue could carry rather than the one the pre-flight was written for. A
transfer whose destination exists is no longer refused: the service prepares the
jobs, retains them as one pending operation and answers `202` with its id
(`pending_conflict_operation`), lists them from `/api/transfers` while polling,
and applies exactly one `overwrite`, `skip`, `cancel` or local-pane `rename`
decision from `POST /api/transfer/conflict-decision`. Decisions expire after
fifteen minutes, drop with their tab, are superseded by a direct overwrite retry,
and release their staged drop copies when abandoned. The destination identity
(`size:mtime:kind`) captured with the conflict is revalidated when the decision
arrives, and an approved overwrite carries it into the queue so the worker
refuses to run if the destination changed again; the binding stays on the task
so a retry cannot outrun it.

That gives `check_local_conflicts_and_overlap` its first production caller:
`handle_conflict_decision` re-runs it for each retained local-copy job before
queueing. Under the `Overwrite`/`Rename` policies the decision resolves to, the
function contributes only its two shape-independent refusals — the source
landing on itself and a directory copied into itself — and the second is
computed against the real destination parent, so a job whose target name differs
from its source name is unaffected. The per-name conflict list remains without a
caller for the reason above: it needs the multi-select local transfer to say
which names to ask about, and a single-item job already answered that question
before it was retained.

### P1 — desktop scheme handling **(ledger: `desktop.scheme-handlers`)** — **delivered on both prefix paths; the session default is still untested**

No longer red: the smoke passed at `7254497` on the CMake prefix path (its first
verdict ever) and at `6872e35` on **both** prefix paths — step 17 (Make) and step
18 (CMake) — and the `.deb` job that contains them was fully green there, with
every one of its four historically-silent steps executing. At `4629b65` the
notices had shown the entry, the prefix's cache row and `gio mime`'s resolution
all naming `linscp.desktop`, with only `xdg-mime query default` answering nothing
in a search path the smoke itself had emptied; the claim therefore moved to the
registration row and `gio`'s answer (§1.3), and that is what now passes.

What is still missing, and none of it is what the smoke tests: a session's own
defaults (the smoke installs into a custom prefix, so no session default is ever
consulted), Android deep links, untrusted-URL validation, and Windows
registration, which stays opt-in. The ledger row keeps its `Development +
evidence` classification for that reason.

### P2 — the release socket check convicted the emulator image, not the artifact (§1.4)

Raised as a P0 product defect on the strength of the survivor probe at `4629b65`, and
retracted at `7254497` on the strength of the two probes that followed. The row is
real and it is this process's — it dies when the process dies — but the same device
had a Google-signed system process holding one, `ro.debuggable` is 1, and the library
this app runs is byte-identical to `target/<triple>/release/`, which cannot contain
wry's call. So the socket is what this image does to a process that hosts a WebView,
and the check was failing the job for it.

*Development, done here:* the launch check treats another live process holding such a
row as the discriminator it is — it reports the image's behaviour and names that
process, and refuses only when this build is the only one on the device with a row
(`tools/android_release_launch_check.sh:115-131`, `:202-215`); and the artifact-side
assertion moved to the build step, which scans every library it packages for
`setWebContentsDebuggingEnabled` and refuses the build when a release one carries it
(`.github/workflows/android-build.yml:299-365`). GitHub publishes at most ten
annotations of one level per step, and the first two versions of this probe
emitted eleven notices, so `resolved wry` — the one fact the dependency reading
turns on — was dropped twice; the probe now skips byte-identical
`target/**/build/<crate>-<hash>/out/` twins and folds the three resolved versions
into a single notice, which is what the run at `3729d1e` tests.

*What the first run of both fixes said* (`3729d1e`, run `46856498629`, job
`143374331969`): step 16 passed publishing **nine notices, one under the
ten-per-step cap**, so the folded `resolved wry 0.58.2, tauri-runtime-wry 2.13.0,
tauri 2.13.0` line appeared for the first time in three runs, and all six digest
notices read `no setWebContentsDebuggingEnabled` — x86_64 `94c1364a0d34111e` at
44755472 bytes and arm64 `d67384edfb44f265` at 44059376, each identical across the
built tree, the packaged jniLibs and the APK entry - so the step charged nothing to
the artifact. Step 23 then **passed on the new branch**: the image had a foreign
row, the check reported it instead of refusing, and the job went green.

*Development:* one thing still open, one closed. Open: the release check has never
run against a user-build image (`google_apis_playstore`, `ro.debuggable=0`), so "no
socket" has not been observed on a device that does not hand one to every WebView
host; until it is, the artifact-side refusal in the build step is what protects the
shipped library, and the device-side check is what protects against this build being
the only process on the device that asked. On this branch that run is scheduled
rather than merely wanted: a third job, `user-build`, boots a Play Store image,
downloads the signed job's own uploaded APK and reports its digest before driving it
through the same check, rebuilding nothing, so the verdict is about the artifact that
job shipped and that job's image is left alone. It has not run, and this workspace
has no adb and no emulator to run it in. Closed: the check has a notice on success.
It used to have **no `::notice::` site at all**, and `tools/run_cargo_ci.py` annotates
only a nonzero exit, so a passing run published nothing about how many foreign rows
were live, which process held them, what `ro.debuggable` said, or whether the control
row at 47821 appeared — all of that sat in a job log this environment cannot read. The
notice now names the package, the pid, how many rows matched that pid, `ro.debuggable`
and the verdict, and the line beside it names the data directory; `ro.debuggable` is
read before the socket branch rather than inside it, because the run that confirms
anything is the one that finds no socket, and that path used to print nothing about
the image it found none on.

*Cannot prove here:* no toolchain, no adb and no emulator in this workspace, so no
image can be booted and no library can be inspected directly. What §1.4 quotes is
quoted from the run's own annotations.


### P2 — the shipped artifact is not the same bytes twice, and that is now measurable

The repository commits no `Cargo.lock` and the frontend bundle carries a
minute-precision build stamp, so no two builds of one commit could be compared. At
`3729d1e` that stopped being an argument and became a number: the compare between
`6872e35` and `3729d1e` lists eight files — two workflows, two tools, two test
modules and two documents — and nothing under `crates/` or `ui/`, yet the two
Android libraries are 44755472 and 44059376 bytes against 44755240 and 44059168,
**232 and 208 bytes larger**, with the same three resolved versions reported both
times (`wry 0.58.2`, `tauri-runtime-wry 2.13.0`, `tauri 2.13.0`). The stamp cannot
explain a size delta, because `buildStamp()` (`ui/scripts/build.mjs:15-24`) writes a
fixed-width `VYYYY-MM-DD-HH-MM`. So something below the three versions the probe
reports moved — a crate in the rest of a graph the Windows log at `9d2c62f` counted
at 635 packages, or the toolchain, or the cache state — and no annotation in the run
can say which.

*Development:* commit a `Cargo.lock` and build with `--locked`, and export
`SOURCE_DATE_EPOCH` in the two build steps. The second is one exported variable and
the stamp already honours it, with one trap worth writing down where somebody will
meet it: `buildStamp()` tests only `configured === undefined` and then throws on
anything that is not a positive whole number of seconds, so exporting an empty
string fails the frontend build rather than falling back to the clock. *Cannot prove
here:* with no toolchain no lock file can be generated and no build can be repeated
in this workspace, so what the two runs supplied is the measurement, not the fix.

### P2 — three parallel implementations of features that ship elsewhere

`crates/linscp-service/src/ops.rs` is inside a crate-level
`#![allow(unused_variables, unused_imports, dead_code, clippy::all)]` (`ops.rs:1`;
the same line exists in `lib.rs`, `queue.rs` and `tabs.rs`), so the compiler
cannot report any of this. Nine public functions in those four modules have no
other mention anywhere in `crates/`, `ui/` or `source/gui/web/index.html`:

| Function | Ships instead as |
| --- | --- |
| `ops.rs:495` `read_remote_text_file` | `lib.rs:4688` `remote_edit_read_async` |
| `ops.rs:1218` `compute_remote_checksum` | `lib.rs:2974` `checksum_remote_async` → `session.checksum` |
| `ops.rs:1254` `run_ssh_copyid` | `crates/linscp-engine/src/script.rs` `cmd_copyid`, which the vault-key install route uses |
| `ops.rs:349` `read_local_text_file_via_fs` | the `_encoded` twin at `ops.rs:357` (`lib.rs:6134`, `lib.rs:6207`) |
| `ops.rs:440` `write_local_text_file_via_fs` | the `_encoded` twin at `ops.rs:449` (`lib.rs:8207`) |
| `ops.rs:609` `search_remote_bounded` | `_with_encoding` at `ops.rs:662` (`lib.rs:3141`) |
| `ops.rs:842` `search_local_bounded` | `_with_encoding` at `ops.rs:852` (`lib.rs:8113`) |
| `queue.rs:764` `is_paused` | the pause flag `snapshot()` already returns (`queue.rs:754`) |
| `tabs.rs:158` `load_existing_master_key` | direct `vault.load_master_key` calls (`backup.rs:42`, `auto_reconnect.rs:77`) |

The four `_encoded`/`_with_encoding` pairs and the last two are harmless
duplicates. The first three are **second implementations of shipping features**,
and they matter for two reasons: they rot silently under `allow(dead_code)`, and
a reader — or a ledger citation — can mistake them for the shipped path.
`tabs.rs:158` also carries a latent panic (`arr.copy_from_slice(&*bytes)` on a
vault answer that is not 32 bytes) that nothing can reach today.

*On this branch:* all nine rows above are deleted from `ops.rs`, `queue.rs` and
`tabs.rs`, each grepped caller-free as text across `crates/`, `ui/` and `tools/`
first, so no feature-gated caller was deleted with them — the caveat chunk 4
raised for `enqueue_launch_url` does not apply to a function with no caller at
all. The four crate-level `allow` headers (`lib.rs:2`, `ops.rs:1`, `queue.rs:1`,
`tabs.rs:1`) no longer carry `dead_code`, and the pointless
`#[allow(dead_code)]` on `gui_os.rs`'s `find_program_on_path` — a function with
live callers — is gone, so a new dead function warns again. Line numbers in the
table are pre-deletion.
*Development:* delete the seven that are superseded, keep or wire
`check_local_conflicts_and_overlap` per the item above, and narrow the four
crate-level `allow` attributes so dead code becomes visible again — the allows
are why this accumulated without a warning. (`crates/linscp-platform/src/gui_os.rs:232`
shows the drift: its `#[allow(dead_code)]` sits on `find_program_on_path`, which
has three live callers at `:293`, `:313` and `:342`.)

### P2 — transfer resume **(ledger: `transfer.filepart-resume`)**

The row is development plus evidence and the restrictions are unchanged: GUI
upload resume, ASCII resume and verified resume to granted folders are refused;
FTP/SFTP download resume needs explicit best-effort consent because neither pins
an atomic source snapshot. PR #170 added one thing here worth naming: when an S3
multipart resume record cannot be kept, the transfer now succeeds and the loss is
reported (`crates/linscp-proto/src/s3.rs` sidecar mirroring, `terminal.rs`'s
`LostRecord` channel, `lib.rs:647` `report_lost_records`) — so an interrupted
upload of the same object starts over, and an upload already under way can no
longer be resumed or aborted from here. *Development:* decide whether
guarded-upload resume and provider resume are worth building, and make the
sidecar's durability a property of the vault-backed store rather than of a file
beside it.

### P2 — Kerberos and tunnels **(ledger: `security.gssapi-and-tunnels`)**

Linux isolated-KDC authentication and opt-in delegation pass and are cited as
`engine-kerberos`. Missing: Windows SSPI (no fixture exists), cross-realm and
expired credentials, Android system GSSAPI, GSSAPI key exchange, jump-host
delegation, and an independent review of delegation itself. The row's `unit`,
`live-sftp` and `live-tunnel` citations point at suites no workflow runs.

### P2 — remote desktop **(ledger: `desktop.remote`)**

X2Go is experimental and the external RDP/VNC/SPICE launches are partial: saved
RDP passwords are not passed to viewers, and tunneled SPICE with a separate TLS
port is refused. Rendering, wire encoding, input and lifecycle are asserted
against synthetic frames by nine `ui-*` suites in every job, so what is missing
is a server, not a case — plus the supported-combination decision and a security
review of the unauthenticated loopback forwards.

### P2 — Debian packaging **(ledger: `platform.debian-package`)** — **the build is green; nothing to upgrade from**

Synthetic same-payload upgrade and removal pass on ubuntu-24.04 only, and the
scheme-handler smoke is no longer the red part of this row (§1.3, §2 above). At
`6872e35` (run `46847073206`) **all 21 steps of the `.deb` job succeeded** — the
build (8), the contents check (9), the install smoke (10), the native-window
smoke (11), the same smoke on headless Weston (14), the per-user vault setup
(15), both custom-prefix installs (17, 18), the file-manager actions (19) and the
upgrade/removal exercise (20) — which is the first run in which the four steps
that had never reported a verdict all did.

There is still no historical migration input, because the repository publishes no
releases and keeps no `.deb` artifact: every upgrade the job tests is an upgrade
from a package the same job built minutes earlier. *Development:* publish an
artifact to upgrade from, or record that upgrade testing is impossible by choice
— and if it is published, note that the build is not reproducible today, so two
packages of one commit do not compare byte for byte (chunk 3's *Still open*).

The run at `3729d1e` — the first to exercise the extracted
`tools/desktop_wayland_smoke.sh` and the two-stage window claim — repeated it:
**all 21 steps succeeded again**, so the job is green on two consecutive commits
and the four steps that had never reported a verdict have now each reported one
twice. That is the last thing this row needed from CI; what it still needs is a
published artifact.

### P2 — Android sharing **(ledger: `platform.android-share`)**

Incoming share staging is bounded and host-tested, and the emulator covers one
real `ACTION_SEND`, a blocked manifest retried, and the offer readable after a
force-stop. Missing: a multiple-document share (`am start` builds neither the
parcelable `ArrayList` extra nor ClipData, so it needs the app's own chooser or a
sender APK), outgoing-share receiver/permission/lifecycle coverage, exact-once
delivery across crashes, and a device.

The half that needed no device is done: the host answers when the chooser opened,
not when anything arrived, and the page used to go quiet at that point while the
notice it had already shown said the files were being prepared. It now says the
chooser is open, that the app you pick reads the copies it was granted and may
keep them, and a refusal before any chooser says nothing about one. Both are
named cases in the `gui` suite, which every platform's job runs.

### P3 — two broadcast channels with no subscriber **(decision)**

There are two channels and neither has a receiver, which is why wiring one does
not fix the other. `QueueManager` is constructed with the receiver half of its
broadcast channel dropped in the creating expression (`lib.rs:321`,
`tokio::sync::broadcast::channel(64).0`), and the comment above it (`:315-320`)
already states what follows: nothing later gives it another receiver, so
`receiver_count()` is permanently zero and the two places that would build a
transfer-progress event skip building it — the guard is
`if self.event_tx.receiver_count() > 0` at `queue.rs:1021`. Wiring a listener onto
`event_sender()` alone would therefore **not** make the queue's progress live.

`event_sender` (`lib.rs:4767-4777`) lazily creates the second channel and drops
its receiver the same way (`:4772`, `let (sender, _) = broadcast::channel(128)`),
and its doc comment (`:4747-4766`) records the shape rather than hiding it: no
Rust file in the workspace calls `subscribe`, there is no event-stream endpoint in
the route table, the page's only pushed event is the window's own
`native:file-drop`, the page is poll-driven (`/api/transfers`,
`/api/terminal/frame`, `/api/logs`), and the terminal's bytes sit in a ring buffer
that counts its own dropped bytes precisely so polling can answer without having
seen every event. Every `send` therefore answers `Err(SendError)` for having no
receivers, and discarding that result is correct handling rather than a lost
message. That is a recorded decision, not an oversight — but it is unfinished
product: either push is worth wiring (and then both channels need a receiver, and
`RecvError::Lagged` has to be handled and said, which the same comment names), or
both senders and their documentation should go.

### P3 — the ledger cannot cite 253 of this repository's Rust cases **(tooling)**

811 Rust test attributes live in `crates/`. 558 of them are in files a ledger row
can cite, because `CASE_SOURCES` in `tools/check_upstream_parity.py` maps suite
keys to specific paths; **253 cases in 53 files have no key at all**, so they run
in every job and can never appear in a row's `checks`. The largest are
`crates/linscp-engine/src/restore_journal.rs` (14), `crates/linscp-proto/src/x2go_control.rs`
(13), and six files with 11 each - `container_credentials.rs`, `upload_operation.rs`,
`container_file.rs`, `desktop.rs`, `x2go_bridge.rs` and the KDrive/tunnel group.
By crate the uncitable cases are: engine 101, proto 74, platform 35, crypto 14,
service 13, tauri 7, i18n 6, types 3. Those cases run in CI and cannot be cited,
so the ledger understates real coverage, and a reader cannot tell a row with no
case from a row whose case is uncitable.

`python3 tools/uncitable_rust_cases.py` reproduces these numbers from the tree
(`--all` lists every file), and `tools/tests/test_uncitable_cases.py` keeps the
count honest: it fails if a suite key names a file with no test in it, and if the
survey loses or double-counts a case. This replaces the older 740/519/221 figures,
which had gone stale as cases were added.

**Partly closed on this branch.** `queue.rs` was the file this plan's own chunks
kept adding cases to, and it now has a key: `service-queue` maps to
`crates/linscp-service/src/queue.rs`, is described in all three platforms'
`suites` and named in all three `how` fields beside the same
`cargo test -p linscp-service` step that runs `service-monitor`, and is flagged
not runnable nowhere. Four rows rest a claim on it — `transfer.ascii-automatic`,
`gui.local-to-local`, `platform.android-saf-session-transfers` and
`automation.xml-action-log` — citing fifteen of its nineteen case names, and
`tools/tests/test_parity_inventory.py` pins the set complete: the other four are
named in that test with the reason each is left out, so a twentieth case has to
be cited or added to the list rather than overlooked. That took the uncitable
count from 241 to 221 and `service`'s share from 34 to 13 at that commit; the
survey today reads 253 uncitable cases in 53 files, `service` 13.

The remaining 253 are still prose-only, and one class of them has no row to be
cited by at all: the 47 cases in `tools/tests/test_android_release_signing.py`,
which run in the Android job's check and build steps
(`android-build.yml:100`, `:247`) and in the Windows job's `test_*.py` discovery
(`windows-build.yml:60`), pin the release signing and the launch check's text
rather than a product behaviour, and the ledger has no row for the release job —
so a key for them would have nothing to cite it. *Development:* add suite keys
for the modules whose cases carry a row's claim (satisfying the citation
validation at `check_upstream_parity.py:784`), or make the generated plan say how
many uncited cases each crate has.

Fourteen citations point at suites the ledger itself flags as not runnable on
**all three** platforms: `live-sftp` (4), `unit` (4), `live-dav` (3),
`live-tunnel` (1), `live-s3` (1) and `script` (1). The recorded reasons are two:
the `live-*` and `script` suites are argv-driven and need a `linscp` binary, but
`crates/linscp-cli` does not exist and `test_gui_distribution.py` forbids it, and
`unit` has no build target at all because `CMakeLists.txt` declares
`LANGUAGES NONE` with neither libssh nor PathUtil headers vendored. No
*capability* row relies on those suites alone. Two entries used to —
`lock / unlock / property` (citing `live-dav` and `unit`) and `S3 object
versions` (citing `live-s3`), both `partial` — so their evidence was prose only.
Both now also cite runnable suites: `proto-dav-s3` drives LOCK, UNLOCK, dead
properties, `ListObjectVersions`, delete markers and `?versionId=` against a mock
server in every job, and `proto-webdav` pins the RFC 4918 `If` header and
lock-token XML a later request carries the token in. Every one of those citations is
marked as a pointer in the citing entry's own text - ten entries across the
commands, the additions and the capabilities, 22 cases in all - which
`test_a_suite_that_runs_nowhere_can_only_be_a_pointer` enforces by failing a row
that names one of the eight dead suites without saying so. What still has no
runnable evidence is the command wiring those two entries are about: `script.rs`'s
`cmd_lock`, `cmd_unlock`, `cmd_property` and `versions`, the `-versionid=` switch
on `get` and `rm`, and the token a later upload, delete or move has to carry — no
citable suite drives any of them, which is why both entries stay `partial`.
Beside them, two suite keys used to map to files absent from the tree - `dotnet`
and `powershell`, pointing at `automation/test_dotnet.py` and
`automation/test_psmodule.py`. Both keys are gone, and
`test_every_suite_key_names_a_file_in_the_tree` now fails a key that names a file
outside the tree. The automation rows are no longer out-of-scope entries either:
the wrappers speak the local channel and `tools/windows_automation_smoke.ps1`
runs them in the Windows job.

### P3 — refusal wording is duplicated and inconsistent

`crates/linscp-service` carries **20 refusal literals** for unsupported
operations — 17 in `lib.rs`, 2 in `queue.rs`, 1 in `tabs.rs` — of which 18 are
byte-distinct and **17 are distinct sentences** once case and a trailing period
are ignored. The count excludes three literals that are not refusals: two test
assertions (`lib.rs:23562`, `lib.rs:14588`) and `monitor.rs:633`, which parses a
*server's* `not supported` value out of a monitor reply. An earlier reading of
this row reported 21 strings and 19 sentences, and its "appears three times"
counted one of those assertions as a refusal.

| Sentence | Sites | How they differ |
| --- | --- | --- |
| "Wildcard SSH host keys are not supported" | `lib.rs:1169`, `lib.rs:13377` | one is `api_error(400, …)` with no period, the other `Err(…)` with one |
| "Verified resume is not supported for granted folders; append is also unsupported." | `lib.rs:5663`, `queue.rs:1285` | byte-identical, in two modules; a shorter sibling without the append clause is at `lib.rs:2247` |
| "Dropped names with leading or trailing whitespace are not supported." | `lib.rs:9267`, `lib.rs:9280` | byte-identical, thirteen lines apart |
| "File masks are not supported for remote moves." / "File masks are not supported for moves." | `lib.rs:1938`, `lib.rs:5505` | the same refusal worded two ways, which no period rule catches |

Users see the same refusal worded two ways, and a case or a translation that
matches one spelling misses the other.

**The four groups above are settled on this branch** into five `pub(crate)`
constants at `lib.rs:12025-12043`, used at the nine sites those rows name, so
each distinct refusal now exists once and every site agrees byte for byte. Two
groups turned out to be two refusals rather than one wording written twice, and
the constants keep them apart on purpose:

- The granted-folder resume refusal's **short** form sits in
  `s3_version_download_async` (`lib.rs:2247`), which reads `resume` and has no
  `append` to refuse, while the **long** form sits in `queue_transfer_async`
  (`lib.rs:5663`) and in the queue worker's `execute_task` (`queue.rs:1285`),
  both of which test `resume || append`. Collapsing them would have either named
  an option the first endpoint does not take or dropped the append clause where
  append is what was asked for. The long form is now one constant shared by the
  two modules, which is the duplication that was real.
- The file-mask refusal is **one** sentence shared by `remote_transfer_async`
  (`lib.rs:1938`) and `queue_transfer_async` (`lib.rs:5505`): both refuse a mask
  on a move, and the queue's moves are not only remote ones, so the general
  wording is the true one at both and the remote endpoint's narrower spelling is
  what changed.

The done-when's second clause is **vacuous for these four**: none of the four
sentences appears in any of the four locale files (`locales/de.json`, `en.json`,
`es.json`, `fr.json`), which do carry other refusals such as "Directories are not
supported without recursive mode." These four are returned as API error text and
never enter the translation layer, so there is no per-spelling locale entry to
collapse. Nothing asserts them either — no test, page or locale file quotes the
two strings whose text changed, which is why the settlement was safe and also why
nothing yet pins it.

**The invariant is now a gate.** `check_repo_hygiene.py`'s
`check_refusal_wording` walks every module of `crates/linscp-service/src` token by
token — so a `//` inside a literal stays part of the literal and a quotation
inside a comment stays part of the comment — skips `#[cfg(test)]` blocks,
assertions and comparisons (`monitor.rs` parses a *server's* `not supported`,
which is not a refusal of ours), and fails two things: one sentence spelled more
than one way, and a sentence that has a constant but is still written out at a
site. Six cases in `tools/tests/test_repo_hygiene.py` pin both failure modes, the
exclusions, and the deliberate exception: the granted-folder resume refusal's
short and long forms differ by more than punctuation, so collapsing them would
make one of the two name an option its endpoint does not take.

**The rest is settled too.** Measured the way the rule measures — one token walk
per module, so a `//` inside a literal stays part of the literal and a quotation
inside a comment stays part of the comment — the crate carried **sixteen sentences
written out at 40 sites between them**: `cannot open a directory in the text
editor` at five (`lib.rs` and `ops.rs`), five more at three each (`unsupported
checksum algorithm`, `refusing to edit binary file containing NUL bytes`,
`refusing to transfer a remote symlink`, `cannot overwrite a directory`,
`refusing to overwrite a symbolic link from the editor`), and ten at two each
across `lib.rs`, `ops.rs`, `queue.rs`, `vault.rs` and `backup.rs`. Each is now one
`pub(crate)` constant beside the five above — 21 in all — and every site names it,
from its own module or through `crate::`. The re-measured census is **61
refusal-worded literals for 61 distinct sentences**, so no refusal in
`crates/linscp-service` is written twice or spelled two ways, and the gate fails
either shape if one appears again.

An earlier reading of this row reported twelve sentences at 32 sites and 91
literals for 71 sentences. Those came from a plain literal regex rather than the
token walk: quotes inside comments desynchronize a naive scan, which lost four
groups — `cannot determine the home directory`, `moving from an Android granted
folder to a remote session is unsupported`, `this protocol cannot safely replace
an existing remote file` and `unsupported transfer mode` — and counted literals a
comment or an assertion owns. The figure of 49 before that counted only
`api_error(…)` and `Err(…)` sites in the three files the census named.

The done-when's locale clause is satisfied as far as it can be measured: no locale
carries one refusal sentence in two spellings (`en.json`'s 189 refusal-worded
entries normalize to 189 distinct sentences, and the German, Spanish and French
files carry their own translations), and the refusals settled here are API error
text that the four locale files do not carry at all. What remains open is not
wording: nothing asserts that a refusal is the *right* answer, which §5 of the
audit leaves as a product decision, and the 61 singly-written literals have no
constant of their own, which the gate does not require and no reader depends on.

---

## 3. Features that need evidence, not code

28 of the 47 non-verified rows are classified Evidence in
[feature-development-triage.md](feature-development-triage.md): the
implementation exists and the acceptance needs a device, a third-party server, a
real desktop session or a KDC that no runner here can supply. The generated
[remaining-parity-plan.md](remaining-parity-plan.md) lists each row's acceptance
criteria. By area, the 40 partial rows cluster as: Packaging/platforms 12,
Sessions/configuration 5, Transfers 4, Security/authentication 4, GUI 4, Desktop
integration 3, Synchronization 2, Editing/search 2, Automation 2, SCP 1,
Localization 1.

Three of those clusters are where evidence is most load-bearing:

- **Packaging/platforms (12 rows).** Headless runners are not desktop sessions.
  `desktop.wayland-session` has two scripted surfaces (headless Weston, Xvfb plus
  openbox) and needs a real compositor, input method and scaling;
  `platform.linux-file-events` has never spent a runner's watch budget;
  `gui.local-symlink`'s Windows probe **has now run** and reports success (run
  46635063053 annotation: "this Windows runner created a directory symbolic link
  in a plain directory"), which the triage row does not yet reflect.
- **Sessions/configuration and Security (9 rows).** Physical Android Keystore
  variants and tamper/lifecycle behaviour, a real SOCKS5 and HTTP CONNECT proxy
  against a third-party server, and a real SSH server sampled through the server
  monitor on a host with and without a vendor GPU CLI.
- **Android SAF (4 rows).** Every provider tested so far is the emulator's, and
  a granted folder's bridge cannot distinguish a missing document from an
  unreadable one — a contract, not a bug, recorded at `queue.rs:2367-2373` and in
  the ledger's queue-destination rows.

Also unfinished in the "evidence" sense were two gaps that needed no device:
`editing.encoding-policy` had no Windows line-ending case because the editor
double there is a shell command, and `sessions.rawsettings` asserted families
rather than naming every setting, so a dropped name would not fail a suite.
**Both are closed on this branch.** The editor's pre-upload policy — the `-eol=`
choice, the preserve branch that keeps the endings a file arrived with, and the
BOM it puts back on bytes that lost one — is a function of its own now, with a
case that spawns no editor, needs no shell and touches no server, so all three
platforms cite it; the three end-to-end cases that drive a real editor stay
`#[cfg(unix)]` and say so in the Windows suite registry. The raw-settings case
names all twenty-two settings the row's notes list and finds the key each one
lands under, so a dropped name fails a suite instead of quietly narrowing what a
stored session can carry. Neither case reaches further than the policy and the
parser: no Windows case drives a download, an edit and an upload as one round
trip, and no case of the raw-settings row connects with those values in force,
because the CA directory and the client key are read at connect time rather than
when they are applied.

Re-reading the remaining rows for a third gap of that kind found none. Of the
non-verified rows, eight state a gap that names no device, server or session, and
all eight are scope decisions rather than cases nobody wrote: six say the surface
is not part of the GUI-only distribution at all, `platform.prefix-lookup` needs
the retired CLI's separate core to locate, and `platform.conversion-completeness`'s
guard already runs on Linux and Windows because it reads repository text.

The 28 counted here are the rows whose triage column says `Evidence` and nothing
else. The chunk file's index group B counts 32, because it also carries the four
rows whose triage adds a qualifier — `Evidence + scope`
(`platform.posix-runtime-services`, `platform.terminal-and-console`),
`Evidence + audit` (`security.gui-api-token`) and `Scope + evidence`
(`platform.conversion-completeness`) — and its group C carries the ten that are
decisions rather than work. 5 + 32 + 10 = 47.

---

## 4. Recorded scope decisions — not a backlog

Seven ledger rows are `missing` and all seven are decisions: the retired CLI's
percentage line (`transfer.curl-progress`), its interpreter and literal-command
interfaces (`automation.command-interpreter`, `automation.literal-gui-command`),
its .NET and PowerShell surfaces (`automation.dotnet`, `automation.powershell`),
and the two prefix-lookup rows that assumed a separate core beside a running
binary (`desktop.launcher-prefix`, `platform.prefix-lookup`). None has checks,
and none should.

Seven more rows are classified Out of scope, Scope decision, Scope + evidence,
Optional parity or Optional expansion in the triage — among them
`security.gui-account` (a single-user native app; multi-user isolation only if a
server deployment becomes a goal), `scp.curl-file-transfer` (recursive `D`/`E`
wire streams deferred until a safe-stream design exists) and
`locale.translations` (four languages ship; more need maintainers and human
review). These need a product decision, not development, and this audit does not
treat them as unfinished.

---

## 5. What the product refuses today

These are the answers a user actually gets, from
`crates/linscp-service/src/lib.rs`. They are recorded here because "refused with
an explanation" and "broken" look the same from a bug report, and because three
of them read as bugs:

- **Moves.** Remote directory moves; cross-server and non-WebDAV directory
  moves; same-session moves on some protocols; file masks for moves and for
  remote moves; overwriting a destination ("Moves require a new destination");
  safe directory creation on some protocols; and moving from an Android granted
  folder to a remote session — which tells the user to copy, verify and delete
  by hand.
- **Resume.** Verified resume to granted folders, and append there.
- **Drops and transfers.** Native path drops into granted folders (use a byte
  drop or a local pane); remote transfers whose source or destination protocol
  has no path; dropped names with leading or trailing whitespace; imported
  labels with control characters.
- **Credentials and hosts.** Exporting a session that holds a saved S3 session
  token (the interchange format has no field for it); wildcard SSH host keys;
  SSH jump forwarding for external X11 or Waypipe viewers.
- **Cleanup.** An unknown cleanup target removes nothing and says so.
- **"Only if newer" (added since this section was written, at `9d2c62f`).** A file
  whose timestamp cannot be read on either side is now refused rather than
  transferred: `Cannot check whether '<name>' is newer than its destination:
  <reason>` (`queue.rs:2537`), with the reason naming the side and the operating
  system's own error. The granted-folder download stays permissive on a refused
  read, for the contract reason at `queue.rs:1288-1304`, so this refusal has three
  sites and not four.

This list is `lib.rs` only, which is where the dispatch layer answers. Three more
refusals live beside it in the same crate and are user-visible all the same:
`Disabling TLS certificate verification is not supported.` (`tabs.rs:1121`),
`Invalid FTPS mode '<mode>'.` (`tabs.rs:805`, which is what the site form's
descriptive FTPS values fail closed on) and the granted-folder resume refusal
(`queue.rs:1289`).

The three most likely to be reported as defects: the granted-folder move (it
asks for manual work in a product whose job is moving files), verified resume to
granted folders (it is a contract of the bridge, and no message can make that
feel like anything but a missing feature), and the unauthenticated-viewer
forwarding refusal, which arrives as "not supported" without naming the security
reason.

---

## 6. What this audit could not check

- Actions **logs** are unreachable from here; every CI statement above comes
  from a check-run annotation, so a step that failed without annotating is
  invisible, and an annotation is an excerpt — the Windows job's per-target
  `test result` lines mostly did not survive it, which is why §1.5 argues from
  cargo's stop-at-first-failure order instead of quoting a pass count. All five
  runs for `c2b47ce` have finished, but the X2Go one was cancelled, so it
  reported nothing either way.
- No Rust was compiled or run while writing this, so nothing here is a claim
  that a fix works. The two diagnoses in §1.1 rest on the annotation text, on
  `session_store.rs:10` and on two existing assertions (`lib.rs:20421`,
  `lib.rs:20830`) — and CI has since reproduced the first one on four platforms,
  which is evidence about the failure, not about the proposed fix.
- The §1.2 mechanism was a hypothesis, and implementing the fix showed it was the
  wrong one: the wait a close sits behind is the `config_activity` permit that
  `dispatch_async` takes for every request, with `/api/tabs/close` among the routes
  `needs_exclusive_config_activity` names — not the vault I/O §1.2 suspected (chunk
  2). What still needs a run is the timing: nothing here has measured a close
  against a parked dial, and the fix is uncompiled in this workspace.
- The §1.4 attribution stopped being a hypothesis and became a retraction: two
  runs on two emulator instances found a live Google-signed system process holding
  the same kind of row on images whose `ro.debuggable` is 1, which is what such an
  image does for any WebView host. What replaced it is weaker than it looks — the
  build step's scan for `setWebContentsDebuggingEnabled` is a **string scan**, so it
  proves the literal is or is not in the bytes, not that the call is reachable at
  runtime, and the device-side discriminator has been exercised here only against a
  synthetic fixture. No user-build image (`google_apis_playstore`,
  `ro.debuggable=0`) has been used, so "no socket" has never been observed on a
  device that does not hand one to every host; this branch schedules such a run as
  the Android workflow's `user-build` job, and no run of it exists yet.
- No physical Android device, no third-party provider or server, no KDC, no
  desktop session and no packaged window were involved. `ui-*` and `gui`
  citations describe behaviour against synthetic frames and a stubbed IPC, and a
  Rust service case is not the packaged application.
- Nothing in the chunk file's index group D was executed either. D9 is closed by
  reading `tabs.rs`, not by running its case; D4 and D5 are counts of callers found
  by grep, which finds no caller that reaches a function through a trait object, a
  macro or a name built at runtime; and D2's claim about `buildStamp()` is a reading
  of eight lines of JavaScript that no build here has run.
- A green gate in the list at the top is a consistency check. None of them is a
  parity certification, and neither this document nor the ledger establishes
  that an unlisted feature is complete or secure.
