# Runtime acceptance: 3ac8283

Checked 2026-12-02. Commit under remote test:
`3ac82830fee14c5bd98f5d1b8abdbb951832f20c` (merged PR #190).
Current development branch: `arena/e494ff0b-sshboss`.

This advances chunk 2 in [the audit](incomplete-feature-audit-3ac8283.md).
Evidence is GitHub REST run/job metadata, not an inferred result from source
fixtures. No workflow trigger, permission or signing guard was changed.

## Completed baseline acceptance

| Check | Evidence | Result |
| --- | --- | --- |
| Linux focused recovery and offline Rust suites | [Debian 47249857105, job 144762510983](https://github.com/unsubstantiation/SSHBoss/actions/runs/47249857105/job/144762510983) | Both named steps and entire Linux-check job succeeded. |
| Packaged GTK restore/rekey and Debian package | [Same run, job 144762511276](https://github.com/unsubstantiation/SSHBoss/actions/runs/47249857105/job/144762511276) | Native lifecycle step and whole package job succeeded; Debian workflow completed successfully. |
| Windows recovery, Rust workspace and native vault checks | [Windows 47249857208, job 144762510773](https://github.com/unsubstantiation/SSHBoss/actions/runs/47249857208/job/144762510773) | Named steps and entire workflow succeeded. |
| Backup portability | [47249857075](https://github.com/unsubstantiation/SSHBoss/actions/runs/47249857075) | Workflow success on the exact baseline. |
| X2Go integration | [47249857043](https://github.com/unsubstantiation/SSHBoss/actions/runs/47249857043) | Workflow success on the exact baseline. |

These results include the merged queue retry-help frontend, not merely the
older ac42a98 artifact. They do not include this branch's individual retry
refusal handler. The latter has local browser/Python checks recorded in the
audit but has not been built into a remotely accepted native artifact.

## Android completed: split verdict, not workflow success

[Android run 47249857568](https://github.com/unsubstantiation/SSHBoss/actions/runs/47249857568)
producer job `144762512761` failed at
`Exercise the WebView, Rust IPC and WebDAV transfers, then the signed APK`.
Check annotations identify the release launch check refusing a process-owned
WebView DevTools socket on both attempts on a `ro.debuggable 1` userdebug image
(WebView 124.0.6367.219). Force-stop removed the row, associating it with the
release process. This must not be recorded as success or waived. Artifact-only
cause is not established by those observations.

User-image job `144784153995` independently completed successfully with the same
signed APK, SHA-256 recorded in both producer and user-image annotations:

```text
7cb7f3f05df4e8e0f6b7a4af85a6c6e50195d2dec99e009bf6fc7e4faaf49e49
```

Its annotations record `com.fairuniversal.sshboss` as not debuggable, no matching
owned TCP listener rows, `ro.debuggable 0`, and fingerprint
`google/sdk_gphone64_x86_64/emu64xa:15/AE3A.240806.036/12592187:user/release-keys`.
Thus same-artifact user-image acceptance passed on that emulator; the producer
refusal and entire Android workflow failure remain real. The unsigned check
`144762515543` was skipped. No physical-device/universal-security claim follows.

Next diagnostic work requires controlled same-artifact comparison of WebView
provider/device policy on userdebug versus user images. Do not weaken socket
checks, change signing guards or infer a source fix from one environmental
comparison. No local Android environment exists to run that experiment here.

## Remaining external work

1. Investigate the userdebug release-process DevTools socket refusal above.
   User-image acceptance is complete, but it does not erase producer failure.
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

## Current-branch dispatch blocker

Pushed `arena/e494ff0b-sshboss` and attempted the existing Debian workflow with
`--ref arena/e494ff0b-sshboss`. Dispatch returned HTTP 403 `Resource not accessible
by integration`; no run was created. An authorized repository operator must
arrange current-branch builds. This is a permissions blocker, not a successful
build and not justification for merging or changing workflow guards.
