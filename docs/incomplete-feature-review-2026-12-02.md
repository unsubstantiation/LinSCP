# Incomplete-feature review — 2026-12-02

Baseline: `c01fc508d1a53ba3663a224e6a88621cb141b945`, branch
`arena/28ec0f2c-sshboss`. This is a bounded source review and development plan,
not a feature certification. No application code changed. Cargo is not installed
in this workspace; Rust, GUI, device and live-server tests were not run locally.
Line references below refer to the baseline.

## 1. Reading the existing inventories correctly

The older [inventory](incomplete-features-needing-development.md) and
[chunk plan](incomplete-feature-development-chunks.md) contain historical
failures, subsequent fixes, and repeated “on this branch” updates. Those phrases
refer to their original branches, not this review's branch. Do not turn every
heading in them into a new bug.

The current parity validator reports **187 entries, 78 verified; 119 granular
capabilities, 47 capability gaps**. A gap is not necessarily missing code.
The existing plan partitions those 47 capability rows into five development /
investigation rows, 32 evidence rows and ten scope decisions. That partition is
a useful navigation index, not a new certification of every row in this review.
This review concentrates on current refusals, remaining risks, and corrections
to stale conclusions. The older plan's A/B/C tables retain the row-level detail.

### Findings that should not be reopened from historical prose

| Historical allegation | Current source evidence |
| --- | --- |
| GUI FTPS/TLS fields silently disappear | `tabs.rs:796–855` maps FTPS values, refuses unknown modes and normalizes aliases; the allowlist includes both TLS spellings. |
| Proxy password is lost on an empty GUI field | `tabs.rs:786–794` preserves the stored secret unless explicitly cleared; `lib.rs:6435–6441` supports keep semantics; `saved_proxy_password_is_kept_without_exposing_it` exists. Not a new live-proxy validation. |
| Pane replies are applied out of order | `index.html:3209–3234`, `3496–3525` serialize listings and check request generation and tab identity before application. |
| Sync baseline failures silently become success | `lib.rs:3677` propagates loading errors; `queue.rs:1611–1645` loads fallibly and reports a baseline save failure after completed operations. |
| Bookmark/workspace read errors become empty lists | `lib.rs:6985–7010`, `7188–7205` use fallible store readers; bookmark save checks the existing store before mutation. This is not an exhaustive storage failure-injection review. |
| Android Keystore is only an interface | Implementations exist in `sshboss-tauri/src/android.rs` (`AndroidState`, `MobileBridge`) and `android/SSHBossAndroidPlugin.kt:653–819`. Physical-device hardware backing and key invalidation remain acceptance questions, not proof of an absent implementation. |
| Windows URL registration is absent | `sshboss-platform/src/url_registration.rs` implements explicit per-user registration/removal, ownership checks and launcher quoting. It deliberately does not replace user-selected defaults. |
| All backup/import paths are non-transactional | The newer [backup boundaries](backup-portability.md) distinguish desktop container transactions from Android/legacy journaled restore and selective merge. The older full-restore document is not a universal description of the desktop backend. |

## 2. Remaining development inventory

“Confirmed” below means visible in source or explicitly documented as a current
boundary. “Candidate” means a plausible source-level race, not a reproduced bug.
Priorities are proposed scheduling priorities, not assertions of exploitation.

| ID | Priority / status | Remaining behavior and evidence | Development needed |
| --- | --- | --- | --- |
| R1 | P1 candidate | S3 `mkdir` (`s3.rs:1960–1979`) stats a path, then unconditionally PUTs the trailing-slash marker. Another writer can create/change that marker in between. Create-only uploads already exist at `s3.rs:2485`. | Reproduce a competing marker PUT; condition marker publication with `If-None-Match: *`, map precondition failure, and test metadata/content preservation. A conditional marker cannot atomically exclude a concurrent object at the distinct slashless key or all children of a prefix. Define that contract explicitly. |
| R2 | P1 confirmed boundary | Android/legacy selective imports journal configuration stores but not newly staged keys/metadata; interruptions can leave orphans or added metadata. Desktop uses a container transaction. See `backup-portability.md`, selective import section. | Extend the legacy recovery manifest to key/metadata ownership and publication, or explicitly retain the weaker contract with recovery tooling. Test crashes before/after each publication and journal removal. Do not replace the working full-restore transaction. |
| R3 | P2 confirmed limitation | GUI upload resume, ASCII resume and verified granted-folder resume are restricted; FTP/SFTP best-effort resume cannot pin an atomic source snapshot. See `transfer-resume-safety.md` and inventory §2. | Choose supported protocol/mode combinations before implementation. Preserve fail-closed guards; add immutable-source checks where available and explicit best-effort consent elsewhere. |
| R4 | P2 confirmed limitation | Android granted-folder moves to remote sessions, several directory/masked/overwrite move combinations and native-path drops into grants are refused. See inventory §5 and service refusal constants. | Design copy/verify/delete semantics and provider capability negotiation; make partial success and retained sources explicit. Do not emulate a safe move with unconditional deletion. |
| R5 | P2 confirmed limitation | RDP password handoff is deliberately absent from downloadable tickets; separate-port tunneled SPICE is refused at `lib.rs:11561–11563`; X11/Waypipe jump forwarding is unsupported. External viewers use unauthenticated loopback forwards (`ssh-tunnels.md`). | Decide supported combinations; use a secure viewer-specific secret channel, never argv/ticket plaintext. Separate-port SPICE needs both forwards and lifecycle cleanup. Independently review the local trust boundary. |
| R6 | P2 confirmed limitation | GSSAPI KEX is unsupported (`proto/src/gssapi.rs`); Android has no system GSSAPI runtime. Destination Kerberos settings do not enable jump-host delegation (`ssh-tunnels.md`). Linux GSSAPI and Windows SSPI implementations exist. | KEX/Android/jump delegation are optional protocol/security projects, not small adapter fixes. Require threat-model approval before expansion. Windows AD/cross-realm/expired credentials primarily need evidence. |
| R7 | P2 confirmed refusal | Saving S3 session tokens returns 400 (`lib.rs:6455–6457`); tokens can be supplied when connecting. | Decide whether temporary tokens should persist at all. If yes, implement encrypted storage, keep/clear semantics, expiry UX and backup rules; avoid treating a token as an ordinary extra field. |
| R8 | P2 product decision — **the dialogue half is delivered**; the multi-source list is still unwired | Local transfer overlap/self-copy guards are wired (`queue.rs`, `local_directory_into_itself`/`canonical_write_root`), but the multi-source conflict preflight's list has no production caller. Queue `Ask` no longer refuses: a conflicted transfer is retained as one pending operation and answered from the queue panel (`/api/transfer/conflict-decision`), with cancellation, expiry, polling and execution-time destination-identity revalidation. The preflight itself is now called at decision time with the `Overwrite`/`Rename` policies, where it contributes only its self-copy and directory-into-itself refusals. | Keep the multi-source list unwired until a call site has its shape (a multi-select local transfer into a folder); do not insert a destination-directory helper into a single-item/full-target path. The pending-decision code is unexecuted here (no toolchain, branch dispatch refused), so treat it as reviewed source, not verified behaviour. |
| R9 | P3 tooling gap | Existing plan D6 records 221 uncitable Rust cases in 50 files and fourteen dead-suite citation pairs. These are historical counts, not re-measured here. Current gate counts 812 Rust test attributes; python3 tools/uncitable_rust_cases.py counts 811 cases, 253 of them uncitable. | Generate a per-module coverage/citation report, distinguish unexecuted pointers from executable evidence, and add source maps incrementally. Do not promote rows merely because a citation becomes legal. |
| R10 | P2 build/evidence gap | No `Cargo.lock` at baseline; native dependencies can resolve differently between builds. Existing plan D1–D3/D10–D11 covers deterministic stamps, device attribution and retry observability. | Decide lockfile policy, pin reproducible inputs, and compare repeated artifacts. Preserve first-attempt diagnostics when retrying fixtures. A retry is not evidence that a product defect was repaired. |

## 3. Evidence backlog, not proof of missing implementation

Use the older chunk plan's B table for its 32 capability IDs. The work groups
remain useful: actual desktop/Wayland/file-manager behavior; physical Android
SAF providers, lifecycle, share resolver and multi-file senders; external
protocol servers and production proxy environments; upstream XML sample
compatibility; encoding/line-ending fixtures; independent IPC/delegation review;
and historical Debian upgrade/removal. A headless window, synthetic frame,
mocked route or isolated KDC only establishes the behavior it exercises.

`ui/src/platform/capabilities.ts` is a default/override policy, not a live backend
probe. It intentionally disables GSSAPI KEX everywhere and system GSSAPI / SSH
agent defaults on Android, and separates SAF permissions/symlinks from plain
filesystem actions. Presence of `desktopLaunchers`, `terminal` or
`backgroundTransfers` must not be interpreted as proof of every protocol,
viewer or process-lifetime combination. No stale flag defect is established
by this review; backend-negotiated capabilities and refusal tests would provide
stronger evidence than user-agent defaults.

Scheme handling also needs OS-level acceptance rather than an “absent handler”
claim: Windows registration exists, and `sshboss-tauri/src/lib.rs` has a bounded
URL enqueue path and tests rejecting an unsupported scheme and queue overflow.
Those tests do not certify every untrusted URL or Android resolver path.

Retired standalone CLI/.NET/PowerShell interfaces, old prefix-lookup behavior,
recursive SCP D/E streams, multi-user GUI deployment and additional translations
remain scope decisions. Only promote them into backlog after explicit approval.
Likewise, polling rather than a broadcast subscriber is a recorded design
choice, not automatically a broken progress feature.

## 4. Fresh master CI observations (not this branch's test results)

Read from GitHub run/job metadata and check-run annotations on 2026-12-02.
Latest listed master commit: `0f42bca0b428dfb1315da0d170544cb3c491615a`,
which differs from this review's baseline. No claim that this branch introduced
these failures is justified.

- [Debian 46879969670](https://github.com/unsubstantiation/SSHBoss/actions/runs/46879969670):
  Linux checks/unit job succeeded; package job failed in **Exercise native session
  editing, backup, restore and rekey**. Annotation traceback points to
  `desktop_vault_lifecycle_smoke.py:126`, timeout waiting for file chooser close.
  UI dump reports a missing `/runner/work/_temp/.../home` path. Investigate chooser
  path/environment handling before labeling restore broken.
- [Android 46879969702](https://github.com/unsubstantiation/SSHBoss/actions/runs/46879969702):
  failed in **Exercise the WebView, Rust IPC and WebDAV transfers, then the signed
  APK**. Annotation identifies an app-process DevTools socket that disappears on
  force-stop, on an emulator with `ro.debuggable: 1`. APK/native-library hashes
  match the packaged bytes and no `setWebContentsDebuggingEnabled` string was
  detected. The process attribution is evidence; the conclusion that *only the
  artifact* explains it is not established on this image. Test the same APK on
  a non-debuggable user image and retain provider/build diagnostics.
- The same commit's Windows build **46879969994**, X2Go **46879969757** and
  cross-OS backup portability **46879969706** succeeded. Success is scoped to
  their fixtures, not universal interoperability.

## 5. Independently reviewable development chunks

| Chunk | Depends on | Scope | Acceptance / stop condition |
| --- | --- | --- | --- |
| 1. Restore trustworthy CI attribution | None | R10 plus the two current failures | Preserve chooser/runtime diagnostics; validate temp paths; run the identical APK on a user image; bounded retries publish first failure and retry outcome. No blanket xfail. |
| 2. S3 marker create contract | None | R1 only | Concurrent marker creation returns conflict without changing its content/metadata; absent marker succeeds; denied HEAD/PUT and conforming-server preconditions tested; slashless-key limitation documented. |
| 3. Legacy selective-import recovery | None | R2 only | Fault/crash matrix covers key bytes, metadata, stores and journal; reopening either recovers or fails closed; pre-existing shared keys never deleted. Desktop transaction fixtures stay green. |
| 4. Move/resume contract | Product decision | R3–R4; split provider moves from resume into separate PRs | Capability matrix and precise partial-result UX first; source changes/interruption/cancellation tests; no deletion of unverified sources. |
| 5. Credential/viewer choices | Security/product decision | Separate PRs for R5, R6 and R7 | Viewer interoperability, redaction and cleanup tests; delegation review; token expiry/keep/clear tests if persistence approved. Explicitly retain unsupported cases otherwise. |
| 6. Interactive conflicts | Product decision | R8 | Pending decisions survive queue polling, cancel cleanly and revalidate destination before writing; no stale tab or path decisions. Otherwise retain documented refusal. |
| 7. Evidence and ledger maintenance | Can run in parallel | R9 and §3 | Re-measure uncitable cases; label non-running suites; add per-platform environment/result links without promoting unsupported combinations. Run real device/server/desktop acceptance separately from synthetic tests. |

## Chunk 1 implementation progress

Implemented on `arena/28ec0f2c-sshboss` (not yet exercised by native CI):

- Native chooser fixture roots are canonicalized. The selected backup must be
  an existing regular file before each attempt. The bounded retry now dismisses,
  **reopens and re-enters the full path**, rather than treating cancellation as
  selection. Timeout accessibility dumps remain in the first attempt's log;
  failure reports include root/home/backup existence without dumping secrets.
- Android's user-image job uses the verified upload's artifact ID and an explicit
  dependency condition, allowing it to run even if the producer's later smoke
  fails. It does not rebuild the APK. The script reports APK digest, device
  fingerprint and WebView provider before installation and refuses the user-image
  test if `ro.debuggable` is not exactly `0` (including unreadable).
- A foreign socket no longer excuses a socket on a non-debuggable user image.
  The solitary-process failure no longer asserts that only the artifact could
  explain a socket on a debuggable image. Refusals still fail the check.
- Nested Android smoke commands now use `bash -ec`, so a failed first command
  cannot be hidden by a later successful command. Retry attempts print the exact
  escaped command and preserve earlier output.
- Added chooser behavioral tests, executed shell environment-guard tests and
  workflow wiring assertions; both new suites are explicitly run by Debian CI.

Validation after implementation: **326 Python tests passed, 12 skipped**;
Python syntax, shell syntax, diff whitespace, repository hygiene, CI execution,
parity, shared-frontend and platform-conversion checks passed. The first full
suite exposed missing workflow wiring for the new tests; wiring was added and
all tests passed on rerun. No native GUI, APK build, emulator or GitHub Actions
run was performed here. Canonical paths and corrected retry control flow do not
prove the missing-home chooser failure is resolved; the same-artifact user-image
socket verdict and first-attempt/retry results remain CI acceptance work.

### Chunk 1 continuation: executable verdict tests and CI handoff

The full Android launch script now has executable fixture tests for no socket,
user-image process sockets (including a foreign row), a solitary process socket
on a debuggable image, the existing confounded-image report, and a stale row
surviving force-stop. These test shell decisions with fake adb responses; they
are not device-security evidence. Full Python suite: **327 tests, OK (12 skipped)**.

Implementation was committed and pushed as `8019cea` on this review's branch.
Dispatching `debian-build.yml` for that branch failed with GitHub HTTP 403,
`Resource not accessible by integration`. The chained Android dispatch did not
execute, and the subsequent branch run listing was empty. No CI success is
claimed. An authorized Actions operator can start validation with:

```sh
gh workflow run debian-build.yml --ref arena/28ec0f2c-sshboss
gh workflow run android-build.yml --ref arena/28ec0f2c-sshboss
```

Branch Android dispatch runs the unsigned check, not the master-only signed
producer/user-image jobs. The signed artifact comparison still requires a
permitted master run after review/merge; no release guard was bypassed here.

### Emulator action command-boundary correction

A subsequent user-supplied run failed before any smoke executed:
`/usr/bin/sh -c run_with_retry() {` → unexpected EOF, expecting `}`.
The inline retry functions were incompatible with the emulator action, which
runs each nonempty `script` input line separately through a shell. The earlier
syntax/tests did not model that action boundary; their passing result did not
validate the workflow input.

All three emulator steps now invoke `tools/android_emulator_ci.py` with complete
single-line commands. The helper owns the two-attempt retry, command reporting,
first-failure stop, backup-only pass and user-image environment requirement.
A regression test executes each workflow input line independently with
`/bin/sh -c`; helper tests cover retry exhaustion, whole-sequence restart and
mode/environment wiring. These tests also run in both Android configuration
check steps, before costly builds. Full suite: **330 tests, OK (12 skipped)**.
Repository hygiene and whitespace checks passed. This fixes the reported shell
syntax failure; native/emulator runtime acceptance is still not claimed.

## Chunk 2 implementation progress

Added signed create-only S3 marker publication (`If-None-Match: *`) with explicit
409/412 conflicts, no unconditional retry, and HTTP-200 confirmation. Prefix
lookup now propagates denied/read/XML/shape failures rather than treating them
as absence; bucket creation refuses non-404 HEAD failures. This also changes
`stat` callers to see prefix lookup failures instead of an absent path.

Three Rust HTTPS fixture tests cover deterministic competing marker publication,
content/metadata preservation, signed conditions, absent/present paths, denied
HEAD/list/PUT, 409, malformed listing and HTTP-200 error documents. **Cargo is
unavailable; these tests are uncompiled and unexecuted**, including the proposed
red/green reproduction against the prior implementation. Static gates pass,
with 745 Rust test attributes inventoried. Exact-marker protection does not
reserve the distinct slashless key or its children. See
[S3 folder creation](s3-folder-creation.md) for the contract and test command.
Chunk 2 runtime/provider acceptance remains open; no ledger row was promoted.
The full Python suite also passed: **330 tests, OK (12 skipped)**; this does not
compile or exercise the new Rust tests.

## 6. Checks run in this review

Passed at baseline: `check_upstream_parity.py`, `check_ci_test_execution.py`,
`check_repo_hygiene.py`, `check_shared_frontend.py`,
`check_platform_conversion.py`, `compile_translations.py --check`,
`build_unified_locales.py --check`, and
`python3 -m unittest discover -s tools/tests` (**319 tests, 12 skipped**).
No generated inventories were rewritten. These are consistency/static/tooling
checks, not Rust compilation or protocol acceptance. No Cargo, npm, native GUI,
Android device or live protocol execution is claimed. R1 requires reproduction;
the broad evidence inventory and old exact uncitable-case counts were not
independently revalidated end to end.
