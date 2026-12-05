# Incomplete features after PR #186

Reviewed baseline: `1627f449f5d9889790b72e56fbb5e496b14873aa` (master).
Date: 2026-12-02. Working branch: `arena/b161197f-sshboss`.

This bounded source audit replaces the scheduling order of the
[previous audit](incomplete-feature-audit-4caeb73.md), not its historical record.
Cargo/rustc are unavailable locally. Static checks, source fixtures and citation
maps must not be described as compiler/runtime or production acceptance.

## Merged implementation versus unfinished work

PR #186 landed named-case evidence reporting, verified chooser entry and a
nine-boundary service subprocess-death fixture. Do not reschedule these as
absent code. The actual GTK selector/window-focus assumptions, execution of the
new Rust cases, other store/material crash permutations and power-loss behavior
still need evidence or further development. PR #185's resume/move contracts and
refusal matrices likewise did not enable the refused capabilities. PR #184's
legacy selective-import ownership journal and desktop's existing container
transactions remain implemented; no directory-wide cleanup sweep is needed.

PR #183 already implemented conditional S3 marker publication and Android
artifact/user-image attribution. Marker protection is not a prefix-wide lock.
Existing Keystore, Windows URL registration, FTPS mappings, proxy-secret keep
semantics and pane reply generations must not be re-listed as absent from old
prose. None of these observations is universal interoperability certification.

## Current incomplete-feature list and reviewable chunks

Chunk order is a bounded execution plan, not severity ranking. The P1 runtime
work can proceed in parallel on a toolchain/native runner. Product/security
extensions need explicit supported-combination decisions before changing guards.

| Chunk | Priority/type | Incomplete behavior / source | Development and acceptance |
| --- | --- | --- | --- |
| **1. Explain upload-resume refusal precisely** | P2 user-facing safety UX; small first fix | GUI upload resume is absent, but `queue_transfer_async` reports only a download-oriented list of supported modes. | Give remote upload attempts a specific refusal with fresh-upload guidance and explicit remote-partial retention; retain HTTP status, all safety guards, and the existing protocol/destination-state regression matrix. **Implemented below; not upload-resume support.** |
| **2a. Validate and complete selective-import crash coverage** | P1 runtime + targeted tests | Nine service process-death stops now exist in `lib.rs`/`backup.rs`; not every file, TLS/shared metadata, preset/reconnect store or recovery permutation is terminated. | Compile/run baseline and branch on Linux/Windows, packaged Android recovery; add missing store/material combinations in reviewable PRs. Pre-existing bytes and sessions must survive rollback; committed references must decrypt. Power-loss acceptance is separate. |
| **2b. Native restore chooser acceptance** | P1 investigation | `native_chooser.py` and native lifecycle smoke now verify focused Location entry/readback and reject ambiguity. Prior baseline GTK smoke timed out. | Run real GTK/AT-SPI packaged smoke, record exact widget/window/focus failures and selected-file delivery. No cancellation-as-success, unbounded retry or xfail. Source helper tests do not settle GTK naming/focus behavior. |
| **2c. Android same-artifact user-image acceptance** | P1 evidence plumbing investigation | Separate user-image job exists, but an earlier run failed downloading its artifact after retries. | Diagnose artifact transfer from actual logs before changing ZIP/raw formats or adding retries; run the identical signed APK on verified non-debuggable image. Do not confuse download failure with device-security verdict. |
| **3. Reproducible build inputs** | P2 build | No tracked `Cargo.lock`; native dependencies resolve from ranges. | Toolchain-generated reviewed lock policy, appropriate locked CI and repeated artifact comparison. Do not fabricate dependency resolution or claim timestamp controls alone establish reproducibility. |
| **4a. Conditional GUI upload resume** | P2 capability expansion | Refused for every GUI remote upload protocol. ASCII and verified SAF resume also refused; FTP/SFTP cannot pin source snapshots. | Follow `resume-capability-contract.md`: one approved protocol first, owned stage/checkpoint, source/part identity, concurrent ownership and conditional final publication. Range GET does not establish WebDAV range-write support. Preserve other refusals. |
| **4b. Safe provider/directory moves** | P2 capability/provider design | SAF-to-remote lacks conditional source deletion; cross-server/non-WebDAV directory, masked and overwrite moves restricted. | Follow `safe-move-contract.md`: delete exactly the verified source identity/version, partial/unknown outcome UX, cancellation and retry rules, selected-leaf manifests for directories. Never substitute generic copy/delete. |
| **5. Interactive conflict handling** | P2 queue/UI project | Queue Ask refuses rather than waits for decisions; multi-source preflight has no production caller. | Pending-decision IDs/state, polling/UI, cancellation, stale-path handling and revalidation immediately before mutation; retain overlap/self-copy guards. |
| **6a. Viewer/tunnel combinations** | P2 optional security expansion | Separate-port SPICE tunneling, X11/Waypipe jump forwarding and RDP saved-secret handoff restricted. | Decide combinations and local trust model; secure viewer-specific credential channels and tunnel lifecycle tests. Never passwords in tickets/argv. |
| **6b. Kerberos extensions** | P2 optional protocol/security | GSSAPI KEX unsupported; Android lacks system GSSAPI; destination settings do not imply jump delegation. | Threat-model approval before expansion. AD/cross-realm/expired-ticket acceptance for existing Linux GSSAPI/Windows SSPI is separate. |
| **6c. Saved temporary S3 tokens** | P2 product decision | Connect-time tokens exist; save-session and export explicitly refuse persisted tokens. | Decide persistence policy; if approved, encrypted keep/clear, expiry UX and backup rules. Do not store as an ordinary raw field. |
| **7. External acceptance and evidence maintenance** | P2 evidence | Physical SAF/share/lifecycle, native desktop/file managers, production servers/proxies, upstream XML samples, historical Debian upgrades and independent security review. | Exact environment/artifact/command/results. The merged citation tool is a source-pointer inventory, not an execution report; attach real run outcomes without promoting unsupported combinations. |

The parity ledger reports 187 entries / 78 verified and 119 granular
capabilities / 47 gaps; gaps include missing evidence and scope choices, not
47 absent implementations. Retired CLI/.NET/PowerShell, recursive SCP directory
streams, extra languages and multi-user GUI deployment remain scope decisions.

## CI observations and limits

At inspection all five master workflows for this baseline were in progress:
[Debian 47063164645](https://github.com/unsubstantiation/SSHBoss/actions/runs/47063164645),
[Windows 47063164623](https://github.com/unsubstantiation/SSHBoss/actions/runs/47063164623),
[Android 47063164703](https://github.com/unsubstantiation/SSHBoss/actions/runs/47063164703),
[backup 47063164620](https://github.com/unsubstantiation/SSHBoss/actions/runs/47063164620),
[X2Go 47063164644](https://github.com/unsubstantiation/SSHBoss/actions/runs/47063164644).
No verdict is inferred and these runs do not validate this branch's changes.

For older master `4caeb73`, Android user-image job 144052094913 in run
47043932549 reported artifact download/extraction failure after five retries.
That annotation does not establish a raw/ZIP incompatibility or device failure;
no speculative format change is made. The separate signed-release job succeeded.
Previous Debian chooser failure and Linux unit success retain their exact
baseline context in the previous audit; do not attribute them to this branch.

## Chunk 1 implementation

Added `GUI_UPLOAD_RESUME_UNSUPPORTED` and a dedicated remote-upload refusal in
`queue_transfer_async`. It says to restart as a fresh upload and that existing
remote partials are not reused or removed. This branch is reached only after
existing append/mode/resume-disabled checks (and the existing FTP risk prompt).
Local-tab copy behavior and download protocol checks are unchanged. Status
remains 400; no task is queued and no transfer capability is enabled.

Updated the existing `upload_resume_contract_refuses_all_protocol_families_without_mutation`
fixture to require the exact new refusal. Its 44 requests span 11 scheme
spellings/families, upload-copy/move and absent/existing destination, with risk
and overwrite approvals supplied. Existing assertions require unchanged source
and destination bytes plus an empty queue. ASCII/automatic-mode and granted-folder
move refusal fixtures remain unchanged. The shared constant avoids duplicated
refusal wording. The fixture is **not compiled/executed locally**.

Required runtime commands on a Rust-enabled runner:

```sh
cargo test -p sshboss-service upload_resume_contract -- --nocapture
cargo test -p sshboss-service resume_contract_requires_binary -- --nocapture
cargo test -p sshboss-service granted_folder_move_upload -- --nocapture
```

This increment improves an incomplete user-facing explanation; it does not
claim the underlying upload-resume feature is delivered. Larger chunks retain
their explicit acceptance and approval gates.

Validation on this branch: **337 Python tests, OK (12 skipped)**; parity/report,
CI execution inventory (764 Rust attributes), hygiene, shared frontend, platform
conversion and whitespace checks pass. Rust/compiler/native/provider execution
remains pending. No ledger verification status was promoted.

### Chunk 1 completion checkpoint

The 44-request upload-resume matrix now also seeds the engine's conventional
remote stage path with another writer's partial bytes and requires those bytes
to remain unchanged after every refusal, in addition to source/destination and
empty-queue assertions. The resume safety guide documents the clarified refusal
and partial retention. No FTP approval, binary/append, disabled-resume, local-tab
or download behavior is intentionally changed. This is still a source fixture,
not executed evidence; native protocol/provider and compiler acceptance remain
pending. Chunk 1's implementation scope is complete, not the upload-resume
capability in chunk 4a.

## Chunk 2 implementation checkpoint

### 2a — preset and reconnect publication crash stops

Extended the real service import subprocess fixture from nine to eleven stops,
adding `presets-published` and `reconnect-published` immediately after their
actual successful writes. Hooks remain cfg(test), thread-local and child-armed.
The fixture now replaces a saved `imported` session with a different host while
retaining an unrelated original session, original transfer preset and reconnect
intention. Source export includes a new named preset so the new write path is
actually reached. Every pre-commit stop must restore sessions, host keys,
presets and reconnect files byte-for-byte and recover the replaced session's old
host. Post-commit assertions require the new host/readable key, both presets and
removal of the replaced session's stale reconnect intention. Before recovery,
bytes must change at the appropriate publication phase, not merely after commit.

This adds coverage of previously omitted store publications; it does not claim
every TLS/material/backfill file, process-death during recovery or power-loss
permutation. The fixture remains uncompiled/unexecuted on this branch because
Cargo/rustc are absent. Required Linux/Windows commands:

```sh
cargo test -p sshboss-service legacy_import_process_death -- --nocapture
cargo test -p sshboss-service legacy_ -- --nocapture
cargo test -p sshboss-engine selective_ -- --nocapture
cargo test -p sshboss-engine material_reservation -- --nocapture
```

### 2b — native chooser failure localization, not speculative relaxation

Completed baseline run 47063164645 has a successful Linux unit job, but its
package job times out in `focused chooser location input` on both bounded
attempts (check job 144103429472). This is now a concrete new failure location,
not the earlier generic chooser-close timeout. The current dump lists named
widgets but can hide unnamed inputs and does not expose focus/editability.

Added bounded chooser-specific diagnostics reporting role, classified label
(location/unnamed/other), focus and editable-interface availability. It does not
emit actual node names, query text values or query password editable interfaces.
The native fixture prints this metadata only on location-input timeout, then
rethrows; selector and retry behavior remain fail-closed and unchanged. Added
helper tests for bounding, password handling and value/name non-disclosure.
These diagnostics are intended to distinguish incorrect accessible name/role,
unfocused entry and failed Ctrl+L activation on the next real GTK run. The
previous global native dump remains unchanged; this is not a general audit or
redaction guarantee for all existing fixture output.

### 2c — Android same-artifact status

Baseline run 47063164703: signed-release job succeeded; the separate user-image
job failed at **Download the signed release APK**. It did not deliver a user-image
runtime verdict. No extra retries, artifact-format guesses, signing bypasses or
workflow guard changes are made here. Artifact-transfer diagnosis needs the
actual download logs/provider service; device acceptance remains open.

### Completion boundary

Chunk 2's new code covers two missing store crash boundaries and the native
failure's missing diagnostics. Chunk 2 is **not fully accepted** until the Rust
fixture compiles/runs, real GTK selection works and same-artifact user-image
execution succeeds. Source/Python results cannot close those runtime gates.

Validation after chunk 2 code: **338 Python tests, OK (12 skipped)**; nine
chooser tests pass. Python syntax, parity/report consistency, CI execution
inventory (764 Rust attributes), hygiene and whitespace checks pass. No Rust,
GTK, emulator or production-provider tests executed locally.

### 2c follow-up — fix the raw-APK versus ZIP-envelope contract

Source inspection now establishes a handoff incompatibility independent of the
generic retry error. `actions/download-artifact@v7`'s checked-in package lock
resolves `@actions/artifact` 5.0.1; its `streamExtractExternal` pipes the downloaded
payload into `unzip-stream.Extract`. The signed producer used `archive: false`,
so the artifact payload was the APK itself. An APK is a ZIP too: extracting it
is not preserving `sshboss-android-release.apk` for the downstream install path.
The generic five-retry annotation alone still cannot prove which extraction or
transport error occurred in the historical run.

References inspected (2026-12-02):
- https://github.com/actions/download-artifact/blob/v7/package-lock.json
- https://github.com/actions/upload-artifact/blob/v7/action.yml (`archive` contract)
- https://registry.npmjs.org/@actions/artifact/-/artifact-5.0.1.tgz
  (`lib/internal/download/download-artifact.js`, `streamExtractExternal`)

Kept the public raw signed APK upload and its artifact ID unchanged. Added a
separate explicitly archived `signed-apk-user-image` artifact containing the
same verified signed APK plus its SHA-256 manifest, produced before debug builds.
The user-image job gates on and downloads only this envelope's exact artifact
ID; it checks the manifest before reporting/launching the APK. No rebuild,
unsigned substitute, new retry, credential exposure or workflow/master guard
relaxation was introduced. This adds a transport copy, not another app build.

Updated signing/attribution wiring tests to require both upload roles, the
archived envelope and manifest, exact consumer ID and pre-launch digest check.
Added a POSIX behavioral test executing the actual workflow digest/report shell
commands with a nested ZIP/APK fixture: a single envelope extraction preserves
APK bytes, corruption fails, and a missing manifest fails without the success
notice. ZIP extraction is modeled with Python, not a claim that GitHub storage
or the action itself ran. Windows retains portable wiring tests and explicitly
skips this shell-only method. Actual GitHub transfer and user-image runtime
acceptance remain pending; signed APK validation/guards are unchanged.

The first full Python run caught the existing one-upload-per-build guard.
Updated it narrowly for Android's two named roles: the first public upload is
still required to be one raw file with no custom name; the sole additional
upload must be the named archived APK/manifest transport envelope. Other build
uploads and all master/manual trigger and protected-environment rules retain
their existing checks. Final validation: **339 Python tests, OK (12 skipped)**;
focused attribution/signing/workflow suites, parity, CI inventory, hygiene and
whitespace checks pass. Actual Actions artifact transfer, emulator/runtime and
this branch's new Rust fixture are still unvalidated.

Final handoff review checked `actions/download-artifact@v7`'s
`src/download-artifact.ts`: when exactly one artifact ID matches,
`artifacts.length === 1` selects the requested extraction path directly. Thus
`android-artifacts/sshboss-android-release.apk` is the intended envelope output;
no merge-multiple workaround or artifact-name directory guess is necessary.
Reference: https://github.com/actions/download-artifact/blob/v7/src/download-artifact.ts
Actual remote transfer and user-image runtime acceptance remain required.
