# Runtime acceptance: session-bound upload recovery

Baseline: acfb38cb24223a89fa5289f13f738d0315136242 (PR #192).
Branch: arena/2d5de61e-sshboss. Date: 2026-12-02.
This is an execution record/handoff, not a statement that the changed branch
passes runtime acceptance. See incomplete-feature-audit-acfb38c.md, chunk 3.

## Baseline execution (completed, not this branch)

GitHub run/job and step results were inspected through the API:

| Platform | Run / job | Observed result |
| --- | --- | --- |
| Linux suites | 47295427830 / 144913689344 | Success, including selective recovery process-death gate. |
| Debian package/native | 47295427830 / 144913688905 | Success: install/package, native window, session/backup/restore/rekey, Weston, custom-prefix Make/CMake and file-manager actions. |
| Windows | 47295427770 / 144913688766 | Success: Rust workspace, Python harness, selective recovery, native vault/permissions/unlock, Explorer and URL registration. |
| Android signed producer | 47295427697 / 144913689488 | Success: Rust host suites, signed APK verification/handoff and WebView/Rust IPC/WebDAV plus signed-APK acceptance step. |
| Android user-image | 47295427697 / 144931201428 | Success: download producer APK and exercise it on a user-build image. |
| Android unsigned diagnostic | 47295427697 / 144913691433 | Skipped, not additional device evidence. |
| Backup / X2Go | 47295427714 / 47295427705 | Success. |

The older userdebug socket refusal is not evidence of failure on this baseline;
conversely these successful baseline jobs do not validate the new session binding,
index, recovery endpoints/UI or the new operation-store process-death fixture.
No new APK digest comparison or artifact download was performed in this audit.
Physical-device/provider, real-server and power-loss acceptance remain separate.

## New process-death and durability-barrier coverage

The engine fixture
`upload_operation::tests::process_death_preserves_capture_and_publication_boundaries`
launches the exact test executable as a real child on Linux/Windows. The child
opens the encrypted capture and stable lease, optionally persists Publishing,
Published or Unknown, then signals only after the relevant barrier succeeds.
The parent requires competing ownership refusal, kills and reaps the child,
reopens the same operation and compares captured bytes and the persisted record.
Prepared remains Prepared; Publishing recovers as Unknown; terminal states do
not authorize publication again. Timeout paths kill/reap before asserting.

`failed_directory_barrier_prevents_network_publication_and_recovers_unknown`
injects a directory-sync failure after encrypted atomic replacement. The handle
must expose Unknown, remain poisoned and refuse network publication; reopening
must not turn persisted Publishing into Prepared. This is deterministic fault
injection, not a physical storage/power-failure test. Production always invokes
the platform directory-sync primitive.

## Explicit desktop gates

Both desktop workflows now run a named 20-minute captured-upload recovery step
with set -euo pipefail and --require-one-test/--exact enforcement for:

- New operation-store child-death fixture.
- New failed-directory-barrier fixture.
- Wrong/missing live scope, before network/state mutation.
- Indexed scope-bound reopen.
- Service recovery filtering/confirmation/Unknown preservation.
- Service terminal capture/index retirement.
- Internal queue confirmed/conflicting publication and refused Unknown retry.

A Python workflow regression protects both OS gates, fixture symbols, exact
commands, timeouts and failure behavior. Existing full HTTPS/workspace/native
steps are not removed. The new tests also remain in their ordinary crate suites.
No ignored fixture, signing/trigger relaxation or continue-on-error added.

## Required fixed-branch execution

Use the exact branch SHA, not master success above. Example commands:

```sh
python3 tools/run_cargo_ci.py --require-one-test cargo test -p sshboss-engine --lib upload_operation::tests::process_death_preserves_capture_and_publication_boundaries -- --exact --nocapture
python3 tools/run_cargo_ci.py --require-one-test cargo test -p sshboss-engine --lib upload_operation::tests::failed_directory_barrier_prevents_network_publication_and_recovers_unknown -- --exact --nocapture
cargo test -p sshboss-engine --lib
cargo test -p sshboss-service --lib -- --test-threads=1 --skip live_
cargo test -p sshboss-proto --test webdav_and_s3 -- --nocapture
```

Also execute Linux/Windows native recovery inspection controls and cancellation
before/during verification, signed producer plus same-artifact user-image checks,
physical-device/provider and conforming real-S3 endpoint/account isolation.
Perform storage power-fault acceptance only in isolated disposable infrastructure
under the earlier runtime-acceptance-ac42a98.md procedure, never on user data.

Local Cargo/rustc, native GUI/device/power-fault infrastructure are unavailable.
Configured gates/source fixtures and Python/GUI mocks do not satisfy this runtime
gate. Branch dispatch results and local validation are recorded below when known.

## Changed-branch validation and dispatch outcome

Source checkpoint: 7c3beea (following b953fdb), pushed to
arena/2d5de61e-sshboss. Local Python suite: 356 passed, 12 skipped; parity/report,
hygiene, CI inventory (795 Rust attributes) and whitespace checks passed. Ledger
unchanged at 78/187 verified; no runtime promotion. No UI implementation changed
in this increment; chunk 2's UI results remain separately recorded.

Attempted each authorized workflow dispatch against this branch:

| Workflow | Outcome |
| --- | --- |
| debian-build.yml | HTTP 403 Resource not accessible by integration; no run created. |
| windows-build.yml | HTTP 403 Resource not accessible by integration; no run created. |
| android-build.yml | HTTP 403 Resource not accessible by integration; no run created. |

Chunk 3 is blocked on an authorized Actions operator/runtime environment, not
complete. Request an authorized dispatch/review with branch/ref and resulting
run/commit IDs; do not merge just to obtain CI, relax branch/signing guards or
supply credentials in chat. Android branch diagnostics may intentionally omit
signed-master-only acceptance; such skipped jobs do not satisfy device acceptance.
No new Rust, native GUI, physical device, live S3 or power-loss result is claimed.
