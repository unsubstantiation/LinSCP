# Incomplete features after PR #187

Baseline: `ca3842d34e1ff635c3b86f4a5b9ce20c736b7d1c` (master).
Date: 2026-12-02. Branch: `arena/37ce5b67-sshboss`.

This bounded source audit supersedes the scheduling order, not the historical
record, of [the previous audit](incomplete-feature-audit-1627f44.md). No local
Cargo/rustc is available. Source fixtures, citation inventories, compilation,
platform runtime acceptance and production interoperability are separate claims.

## Do not repeat merged work

PR #187 implemented explicit GUI upload-resume refusal wording, remote partial
preservation assertions, two additional service crash stops (eleven total),
value-free chooser input diagnostics and a separate signed-APK ZIP envelope
with a digest-checked handoff. These are no longer absent implementations.
The envelope preserves the public raw APK; no signing or master guard was
removed. Actual Actions transfer and non-debuggable-image runtime evidence
remain required. Chooser diagnostics localize a failure, not fix GTK focus.

PRs #184–186 already implemented legacy material ownership/recovery and cleanup
reporting, chooser entry verification and named-case evidence tooling. Desktop
container transactions existed earlier. Resume/move contracts and refusal
fixtures do not mean their unsupported modes have become supported. Conditional
S3 marker creation from #183 protects one marker, not a complete prefix.

Existing Keystore, Windows per-user URL registration, FTPS mapping, proxy-secret
keep behavior and pane reply ordering must not be re-listed as absent based on
historical audits. The ledger's gaps mix code, evidence and scope choices.

## Prioritized work and independently reviewable chunks

Priorities describe risk; execution order starts with a bounded source-confirmed
fix. P1 acceptance work should run in parallel on a suitable runner. Optional
protocol/security projects require explicit supported-combination decisions.

| Chunk | Priority / type | Incomplete behavior / source | Development and acceptance |
| --- | --- | --- | --- |
| **1. Consistent queue retry eligibility** | P2 code / API correctness | `queue.rs` snapshots report retryable whenever cleanup has not started; retry endpoints also require failed/cancelled status and surviving owned staging. Queued/running/completed or missing-stage rows can advertise an unavailable action. | One predicate for snapshots, single retry and retry-all; lifecycle/staging regression fixtures; preserve cleanup-started refusal and execution-time revalidation. **Started below.** |
| **2a. Recovery acceptance and remaining permutations** | P1 runtime + targeted tests | Eleven service crash boundaries now cover material/session/host-key/preset/reconnect/commit publication, but not every file, TLS/shared-metadata/recovery-death permutation or power loss. | Compile/run Linux/Windows engine/service suites and packaged Android recovery; add missing cases independently. Preserve shared bytes and committed reference readability. Process kill is not power loss. |
| **2b. Native restore chooser reliability** | P1 investigation | Prior baseline native smoke times out waiting for focused Location input; strict selector and new role/focus/editability diagnostics exist. | Inspect actual GTK diagnostics and focus/accessibility contract, reproduce and fix based on evidence; preserve bounded retries, exact path readback and closure checks. No cancellation-as-success or unbounded retries. |
| **2c. Android user-image acceptance** | P1 runtime | New APK envelope/manifest handoff exists; real artifact transfer and identical signed APK on ro.debuggable=0 image still need acceptance. | Inspect current baseline run; diagnose transport versus install/runtime failures separately. Keep exact artifact ID/digest, signing checks and master/release guards. No more speculative envelope rewrites. |
| **3. Build reproducibility** | P2 build | No tracked Cargo.lock; native dependency versions float. | Toolchain-generated reviewed lock policy, locked CI where applicable and repeat artifact comparison; do not invent a dependency resolution. |
| **4a. Conditional GUI upload resume** | P2 capability expansion | GUI upload, ASCII and verified SAF resume refused; FTP/SFTP cannot pin atomic source snapshots. | Follow `resume-capability-contract.md`: choose one protocol, owned remote stage/checkpoint, source/part identity, concurrency and conditional publication. Range GET does not prove range-write support. Keep other modes refused. |
| **4b. Safe provider/directory moves** | P2 capability/provider design | SAF-to-remote lacks conditional deletion; cross-server/non-WebDAV directory, masked and overwrite moves restricted. | Follow `safe-move-contract.md`: delete only the exact verified source identity/version, explicit partial/unknown outcomes and cancellation/retry rules; selected-leaf manifests for trees. No generic copy/delete fallback. |
| **5. Interactive conflicts** | P2 queue/UI project | Queue Ask remains refusal, not a pending decision; multi-source preflight lacks production wiring. | Decision IDs, pending UI/polling, cancellation, stale-destination refusal and revalidation before writes. Preserve overlap/self-copy guards. |
| **6a. Viewer and tunnel combinations** | P2 optional security expansion | Separate-port SPICE tunnels, X11/Waypipe jump forwarding and saved RDP secret handoff restricted. | Approve supported combinations and local trust model; secure viewer-specific credential channels, both forward lifetimes and cleanup. No plaintext passwords in tickets/argv. |
| **6b. Kerberos extensions** | P2 optional protocol/security | GSSAPI KEX unsupported; Android lacks system GSSAPI; destination settings do not imply jump delegation. | Threat-model approval before expansion; AD/cross-realm/expired-ticket tests for existing Linux GSSAPI/Windows SSPI separately. |
| **6c. Saved temporary S3 tokens** | P2 product decision | Connect-time tokens exist but session save/export refuses persistence. | Decide lifetime/storage policy, then encrypted keep/clear, expiry UX and backup rules if approved. |
| **7. External acceptance** | P2 evidence | Physical SAF/share/lifecycle, native desktop/file-manager behavior, production servers/proxies, upstream XML samples, Debian upgrades and independent security review remain incomplete. | Exact environment/artifact/command/result records; loopback/mocked/headless results establish only their exercised scope. Citation reporting is not an execution report. |

The parity ledger remains 187 entries / 78 verified and 119 granular
capabilities / 47 gaps. Do not equate gaps with absent implementation or promote
rows because more cases can be cited. Retired CLI/.NET/PowerShell, recursive SCP
directory streams, extra languages and multi-user GUI deployment remain scope
decisions, not approved implementation work.

## Baseline CI snapshot

All five workflows for **ca3842d** were in progress at initial inspection:
[Debian 47077932016](https://github.com/unsubstantiation/SSHBoss/actions/runs/47077932016),
[Windows 47077931784](https://github.com/unsubstantiation/SSHBoss/actions/runs/47077931784),
[Android 47077931892](https://github.com/unsubstantiation/SSHBoss/actions/runs/47077931892),
[backup 47077932047](https://github.com/unsubstantiation/SSHBoss/actions/runs/47077932047),
[X2Go 47077931937](https://github.com/unsubstantiation/SSHBoss/actions/runs/47077931937).
No result inferred; these runs do not exercise this branch's changes. Historical
failures retain their baseline identity in the previous audit.

## Chunk 1 implementation

Added one `transfer_retryable` predicate plus task-level adapter and used it
from JSON snapshots, `retry` and `retry_all_failed`. Eligibility requires a
failed/cancelled task, cleanup not started, and any owned upload staging path
still present. Other task sources retain execution-time validation. Snapshot
eligibility is a current-state hint, not an authorization token or identity/
content guarantee; the retry endpoints recompute it and execution retains all
existing safety checks. A source can disappear after the check. The native
owned-stage existence check may be repeated while snapshots are generated;
there are no remote protocol calls or provider probes added to snapshots.

This narrows snapshot flags to the rules retry endpoints already enforced; it
does not enable automatic resume, pending conflicts or retry after cleanup.
The predicate retains the prior `Path::exists` semantics (including refusal on
metadata errors); it does not add a new source integrity or symlink guarantee.

Added three Rust fixtures covering:
- All lifecycle statuses crossed with cleanup-started state.
- Absent/present/removed owned staging and irreversible cleanup refusal.
- JSON snapshot eligibility across queued/running/completed/failed/cancelled states.

The new Rust fixtures are uncompiled/unexecuted locally. Run on Linux/Windows:

```sh
cargo test -p sshboss-service retry_eligibility_tests -- --nocapture
cargo test -p sshboss-service queue_ -- --nocapture
```

No frontend capability, retry request schema, transfer flags, cleanup behavior
or ledger verification status is intentionally changed.

Validation: **339 Python tests, OK (12 skipped)**; focused parity inventory suite
35 tests passed. The first full run caught the queue module's explicit citation
accounting guard. Updated its count from 21/19 attributes/names to 24/22 and
listed the three new server-state cases as deliberately uncited, with reasons;
no GUI evidence or ledger status was promoted. Final parity/report, CI inventory
(767 Rust attributes), hygiene, frontend/platform conversion and whitespace
checks pass. New Rust fixtures and endpoint behavior remain uncompiled and
unexecuted locally. Source-based review, not runtime certification.

### Chunk 1 integration follow-up

Extended the existing service failed-upload fixture to remove its owned stage
after failure and require `retryable: false`, refusal by single retry and zero
accepted tasks from retry-all. The task must retain its Failed status/error,
and the competitor's remote destination bytes must remain unchanged. Restoring
only this fixture's original stage bytes must restore eligibility and preserve
the existing successful retry/cleanup path. This explicitly checks dynamic
snapshot/controller agreement, not just the pure predicate. Existence is not
source authentication; no content-identity guarantee is added.

For this Rust-fixture-only follow-up, parity/report consistency, CI inventory,
hygiene and whitespace checks pass. The full Python suite was not rerun; its
previous 339-test result does not compile/run this Rust case. Required runtime:
`cargo test -p sshboss-service queue_failed_upload_keeps_staging -- --nocapture`,
plus the retry eligibility and full queue suites listed above. Rust execution
remains pending because Cargo/rustc are unavailable locally.
