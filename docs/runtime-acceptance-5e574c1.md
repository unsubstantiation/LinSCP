# Runtime acceptance handoff: 5e574c1 regression fix

Branch: arena/cdd76a5f-sshboss; PR #192. Baseline 5e574c1.
This records chunk-2 execution preparation, not a passing runtime verdict.

## Baseline attribution

Linux job 144847064452 (Debian run 47275172476), Windows job 144847064843
(run 47275172550) and Android-host Rust job 144847064965 (run 47275172488)
compiled baseline sources but failed at the same S3 first-use lease fixture.
The diagnosis and source correction are in incomplete-feature-audit-5e574c1.md.
Android user-image job 144848589875 was skipped, not a device verdict. The
Debian package job 144847064777 was still in progress at latest inspection.
Older baseline native success is not validation of this branch.

## Implemented acceptance gates

Both desktop workflows now have a separately named `Exercise S3 checkpoint
HTTPS regression` step (15-minute bound) after their focused recovery gate.
It uses the exact integration fixture in webdav_and_s3 through the wrapper's
exactly-one-test enforcement. Missing/renamed/ignored fixtures cannot produce
an empty passing gate. Existing full suites and native steps remain intact.

The wrapper now accepts an explicit single --test TARGET as well as --lib,
with --exact in harness arguments. Conflicting/missing/multiple target selectors
are refused; ordinary wrapper invocations retain prior behavior. Unit tests
cover valid/nonempty integration output, zero tests and invalid selectors.
Workflow tests protect both OS commands, timeout and failure behavior.

These commands are configured but **not yet executed for this fix**:

```sh
cargo test -p sshboss-proto --lib s3::cleanup_sampling_tests::vault_checkpoint_roundtrip_and_lock_failure -- --exact --nocapture
cargo test -p sshboss-proto --test webdav_and_s3 s3_multipart_resumes_from_its_sidecar_and_refuses_a_hidden_completion_failure -- --exact --nocapture
cargo test -p sshboss-proto --test webdav_and_s3 -- --nocapture
```

No local Cargo/rustc/native GUI/emulator exists. Manual branch dispatch previously
returned integration HTTP 403. No triggers, signing/permission guards or
continue-on-error bypasses were added; do not merge solely to obtain CI.

## Still required

- Authorized Linux/Windows execution at the fixed branch SHA, including full
  integration suites and packaged native checks, with exact run/job results.
- Signed Android producer and same-artifact user-image results. If release
  socket refusal returns, compare the exact APK/provider/image and retain the
  refusal; prior userdebug failure is not resolved by a host Rust correction.
- Isolated external power-loss testing under the procedure in
  runtime-acceptance-ac42a98.md. Process death is not storage power failure.

No chunk-2 completion, feature enablement or ledger promotion is claimed.

Local checkpoint: 350 Python tests passed (12 skipped); hygiene, CI execution
inventory and whitespace checks passed. These are wrapper/workflow/source checks,
not the Rust/native execution results required above.
