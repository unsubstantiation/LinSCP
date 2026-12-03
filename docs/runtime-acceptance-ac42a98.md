# Recovery and native acceptance: ac42a98

Checked 2026-12-02. Baseline under test:
`ac42a989bd73f6bdca932927817579c5e70fd692` (merged PR #189).
Working branch: `arena/f68ba7f1-linscp`.

This record advances chunk 2 of the [current audit](incomplete-feature-audit-ac42a98.md).
It records job/step evidence, not inferred whole-workflow success. GitHub REST
job metadata was queried directly; redirected raw log access is not required
for the step verdicts below. No new workflow was dispatched or guard changed.

## Completed runtime checks

| Check | Result | Exact evidence |
| --- | --- | --- |
| Linux focused recovery gate | Success | [Debian run 47154913845, job 144426170768](https://github.com/unsubstantiation/LinSCP/actions/runs/47154913845/job/144426170768), step `Exercise selective recovery process-death boundaries` |
| Linux offline Rust suites | Success | Same job, `Exercise offline workspace unit tests` |
| Linux checks job overall | Success | Same job completed successfully, including live protocol and XML-schema steps |
| Windows focused recovery gate | Success | [Windows run 47154913587, job 144426177110](https://github.com/unsubstantiation/LinSCP/actions/runs/47154913587/job/144426177110), step `Exercise selective recovery process-death boundaries` |
| Windows Rust workspace suites | Success | Same job, `Run the Rust workspace unit tests` |
| Android workflow host-side Rust workspace suites | Success | [Android run 47154914049, producer job 144426170348](https://github.com/unsubstantiation/LinSCP/actions/runs/47154914049/job/144426170348), `Exercise the Rust workspace test suites`. This is not execution on Android. |

Both focused desktop gates invoke four fully qualified exact lib-test filters
through `--require-one-test`. Their success therefore includes nonempty execution
of the engine recovery-death fixture, unsafe-target refusal fixture, service
SSH/TLS publication fixture and shared-key metadata-backfill fixture. The
matrices contain 30 service publication cases, eight backfill cases and four
sequential engine staging/recovery stops. Unix-only symlink assertions are not
claimed as Windows execution. No individual raw-log test counts were retrieved;
case counts describe the source fixture matrices, not separately parsed logs.

`git diff --exit-code ac42a989bd73f6bdca932927817579c5e70fd692 --`
for `crates/linscp-engine`, `crates/linscp-service`, both desktop workflow files,
`tools/native_chooser.py`, `tools/desktop_vault_lifecycle_smoke.py` and
`tools/run_cargo_ci.py` returned no differences. Thus these results exercise the
same recovery implementation and gates present on this branch. The branch's
new UI retry explanations were tested locally, not by those baseline workflows.
Do not relabel master results as a full branch-artifact validation.

## Pending — no success claim

- **Packaged Linux GTK restore/rekey:** Debian package job `144426169816` was
  installing dependencies. The native lifecycle step had not run. The observed
  unnamed-text selector correction still needs packaged execution acceptance.
- **Windows packaged native smoke:** job `144426177110` was building the portable
  Tauri application; native vault/Explorer/URL smoke steps had not run.
- **Signed Android artifact/device:** producer job `144426170348` was building
  the signed release APK. Verification, digest/envelope handoff, emulator checks
  and the same-artifact user-image job were not yet accepted. The unsigned
  check was skipped, not passed. Successful host Rust tests are not device proof.
- **Power-loss acceptance:** no machine or storage power-fault environment is
  available. Subprocess death validates restart/recovery, not persistence after
  abrupt power loss. This remains external acceptance, not another mocked test.

## Continuation

Read job metadata for the existing runs rather than rerunning successful tests
or creating more static fixtures. On failure, read the check annotations for
that exact job (`repos/unsubstantiation/LinSCP/check-runs/<job-id>/annotations`)
and diagnose before editing selectors or artifact transport. Do not merge solely
to obtain CI. Manual dispatch previously returned integration HTTP 403; no
permission/signing/branch guard bypass is authorized by this acceptance record.

Local workspace still has no Cargo/rustc/native GUI tools. That limitation no
longer means the baseline Rust changes are wholly unexecuted: the completed
Linux/Windows steps above provide actual remote execution evidence. Conversely,
those steps do not close the pending native/device/power-loss work.
