# Recovery and native acceptance: ac42a98

Checked 2026-12-02. Baseline under test:
`ac42a989bd73f6bdca932927817579c5e70fd692` (merged PR #189).
Working branch: `arena/f68ba7f1-sshboss`.

This record advances chunk 2 of the [current audit](incomplete-feature-audit-ac42a98.md).
It records job/step evidence, not inferred whole-workflow success. GitHub REST
job metadata was queried directly; redirected raw log access is not required
for the step verdicts below. No new workflow was dispatched or guard changed.

## Completed runtime checks

| Check | Result | Exact evidence |
| --- | --- | --- |
| Linux focused recovery gate | Success | [Debian run 47154913845, job 144426170768](https://github.com/unsubstantiation/SSHBoss/actions/runs/47154913845/job/144426170768), step `Exercise selective recovery process-death boundaries` |
| Linux offline Rust suites | Success | Same job, `Exercise offline workspace unit tests` |
| Linux checks job overall | Success | Same job completed successfully, including live protocol and XML-schema steps |
| Windows focused recovery gate | Success | [Windows run 47154913587, job 144426177110](https://github.com/unsubstantiation/SSHBoss/actions/runs/47154913587/job/144426177110), step `Exercise selective recovery process-death boundaries` |
| Windows Rust workspace suites | Success | Same job, `Run the Rust workspace unit tests` |
| Android workflow host-side Rust workspace suites | Success | [Android run 47154914049, producer job 144426170348](https://github.com/unsubstantiation/SSHBoss/actions/runs/47154914049/job/144426170348), `Exercise the Rust workspace test suites`. This is not execution on Android. |

Both focused desktop gates invoke four fully qualified exact lib-test filters
through `--require-one-test`. Their success therefore includes nonempty execution
of the engine recovery-death fixture, unsafe-target refusal fixture, service
SSH/TLS publication fixture and shared-key metadata-backfill fixture. The
matrices contain 30 service publication cases, eight backfill cases and four
sequential engine staging/recovery stops. Unix-only symlink assertions are not
claimed as Windows execution. No individual raw-log test counts were retrieved;
case counts describe the source fixture matrices, not separately parsed logs.

`git diff --exit-code ac42a989bd73f6bdca932927817579c5e70fd692 --`
for `crates/sshboss-engine`, `crates/sshboss-service`, both desktop workflow files,
`tools/native_chooser.py`, `tools/desktop_vault_lifecycle_smoke.py` and
`tools/run_cargo_ci.py` returned no differences. Thus these results exercise the
same recovery implementation and gates present on this branch. The branch's
new UI retry explanations were tested locally, not by those baseline workflows.
Do not relabel master results as a full branch-artifact validation.

## Native/device results now completed

- **Packaged Linux GTK restore/rekey:** Debian package job `144426169816`
  completed `Exercise native session editing, backup, restore and rekey`
  successfully. This is runtime acceptance of the previously diagnosed unnamed
  focused editable text selector correction through the native lifecycle step.
  The entire package job and Debian workflow subsequently completed
  successfully, including CTest, file-manager actions, custom-prefix installs
  and Debian upgrade/removal checks.
- **Windows native checks:** job `144426177110` and workflow `47154913587`
  completed successfully, including native vault placement/permissions/unlock,
  Explorer action and URL registration steps.
- **Signed Android artifact/device:** workflow `47154914049` completed
  successfully. Producer `144426170348` passed release package/signature
  verification, digest/envelope handoff and WebView/Rust IPC/WebDAV/signed-APK
  checks. User-image job `144454987308` passed download, image installation and
  `Exercise the signed APK on a user-build image`.

[User-image job annotations](https://github.com/unsubstantiation/SSHBoss/actions/runs/47154914049/job/144454987308)
record the same SHA-256 in both `Release launch check on a user build` and
`Release APK identity`:

```text
fe3f012d5ef0830059103fb5b00e14a709a85209bc5749fa832514508669049c
```

The annotations identify `ro.debuggable 0`, fingerprint
`google/sdk_gphone64_x86_64/emu64xa:15/AE3A.240806.036/12592187:user/release-keys`,
and `com.fairuniversal.sshboss` as not debuggable with zero matching owned TCP
listener rows. The workflow checks the downloaded SHA-256 manifest before
launching the APK. This is same-artifact user-image acceptance on that emulator,
not physical-device, all-Android-version or independent security certification.
The unsigned check was skipped, not passed.

## Remaining acceptance

- **Power-loss acceptance:** no machine or storage power-fault environment is
  available. Subprocess death validates restart/recovery, not persistence after
  abrupt power loss. This remains external acceptance, not another mocked test.
- **New branch artifact:** all remote results above target `ac42a98`, not the
  new queue retry-help frontend in `3480e31`. The unchanged native helpers and
  recovery implementation have baseline runtime acceptance; a full build of
  this branch has not been claimed.
- **Debian final verdict:** run `47154913845` and both jobs are now completed
  successfully, with no failed or unfinished steps. This closes the previously
  pending baseline package-workflow verdict, not new branch-artifact testing.

## Continuation

Read job metadata for the existing runs rather than rerunning successful tests
or creating more static fixtures. On failure, read the check annotations for
that exact job (`repos/unsubstantiation/SSHBoss/check-runs/<job-id>/annotations`)
and diagnose before editing selectors or artifact transport. Do not merge solely
to obtain CI. Manual dispatch previously returned integration HTTP 403; no
permission/signing/branch guard bypass is authorized by this acceptance record.

Local workspace still has no Cargo/rustc/native GUI tools. That limitation no
longer means the baseline Rust changes are wholly unexecuted: the completed
Linux/Windows steps above provide actual remote execution evidence. Conversely,
the results do not close power-loss or new branch-artifact acceptance.

## External power-loss handoff (not executed)

Use only an isolated disposable VM/storage image or dedicated test device, with
no real user vault or host-shared writable configuration. Record the exact
binary hash, OS/filesystem, storage cache/flush configuration and fault method.
Do not disable sync barriers to manufacture a failure or call process kill a
power cut. A VM reset with host caches intact is not physical storage power-loss
proof; record that limitation explicitly.

For each selected fault boundary (ownership journal publication, partial material
write, store publication, rollback material cleanup and commit/journal removal),
record pre-fault session/material identities and expected committed/uncommitted
outcomes. Restore the same clean fixture for each independent trial. Reboot,
unlock through the normal application recovery path, and verify original/shared
bytes survive uncommitted rollback, committed references remain readable, no
published session references missing material and repeat recovery is idempotent.
Capture any ambiguous outcome without automatically deleting the journal or
retrying the destructive import. Acceptance requires a reviewed result for each
boundary/environment, not simply a bootable application. Existing process-death
fixtures guide boundary selection but cannot satisfy this external gate.
