# Runtime acceptance: 3ac8283

Checked 2026-12-02. Commit under remote test:
`3ac82830fee14c5bd98f5d1b8abdbb951832f20c` (merged PR #190).
Current development branch: `arena/e494ff0b-linscp`.

This advances chunk 2 in [the audit](incomplete-feature-audit-3ac8283.md).
Evidence is GitHub REST run/job metadata, not an inferred result from source
fixtures. No workflow trigger, permission or signing guard was changed.

## Completed baseline acceptance

| Check | Evidence | Result |
| --- | --- | --- |
| Linux focused recovery and offline Rust suites | [Debian 47249857105, job 144762510983](https://github.com/unsubstantiation/LinSCP/actions/runs/47249857105/job/144762510983) | Both named steps and entire Linux-check job succeeded. |
| Packaged GTK restore/rekey and Debian package | [Same run, job 144762511276](https://github.com/unsubstantiation/LinSCP/actions/runs/47249857105/job/144762511276) | Native lifecycle step and whole package job succeeded; Debian workflow completed successfully. |
| Windows recovery, Rust workspace and native vault checks | [Windows 47249857208, job 144762510773](https://github.com/unsubstantiation/LinSCP/actions/runs/47249857208/job/144762510773) | Named steps and entire workflow succeeded. |
| Backup portability | [47249857075](https://github.com/unsubstantiation/LinSCP/actions/runs/47249857075) | Workflow success on the exact baseline. |
| X2Go integration | [47249857043](https://github.com/unsubstantiation/LinSCP/actions/runs/47249857043) | Workflow success on the exact baseline. |

These results include the merged queue retry-help frontend, not merely the
older ac42a98 artifact. They do not include this branch's individual retry
refusal handler. The latter has local browser/Python checks recorded in the
audit but has not been built into a remotely accepted native artifact.

## Android still pending

[Android run 47249857568](https://github.com/unsubstantiation/LinSCP/actions/runs/47249857568),
producer job `144762512761`, was in progress. Host Rust workspace tests, signed
APK content/package/signature verification, digest recording and archived
handoff upload succeeded. The WebView/Rust IPC/WebDAV/signed-APK emulator step
was still running. No user-image job result or final same-artifact device
acceptance is claimed. The unsigned check `144762515543` was skipped, not passed.
Do not substitute host Rust or upload success for device execution.

## Remaining external work

1. Inspect the existing Android run's final producer and user-image results.
   Confirm the APK digest in user-image annotations before recording same-artifact
   acceptance. Diagnose exact failed steps rather than weakening artifact guards.
2. Build and accept the current branch's newer frontend on authorized
   infrastructure. Existing master results are baseline evidence only. Local
   Cargo/rustc/native GUI tools remain unavailable. Earlier manual dispatches
   were denied by integration HTTP 403; do not merge merely to obtain CI.
3. Perform genuine power-loss acceptance on isolated disposable infrastructure,
   following the [external handoff](runtime-acceptance-ac42a98.md#external-power-loss-handoff-not-executed).
   No real user vault or host-shared configuration should be exposed to faults.
   Record binary hash, OS/filesystem, cache/flush configuration, fault method,
   boundary and original/committed material identities. A process kill or VM
   reset with surviving host caches is not physical storage power-loss proof.
   Reopen through normal recovery and verify preserved shared bytes, readable
   committed references, no missing referenced material and idempotent retry.

Power-loss testing is **not executed**. More mock/process-death fixtures cannot
close that gate. No ledger verification or universal interoperability claim is
promoted by this record.
