# Remaining feature-development chunks

Audit date: 2026-11-20. Baseline: `e3f3bc59d615e22823a0a56cb4ee67de3456520f` (PR #166). This is a prioritized, GUI-first plan, not a release certification or a commitment to add every upstream feature. It reviews the current parity ledger and focused safety documents, plus spot checks of queue cleanup, desktop installation and backup code; it is not an exhaustive source or security audit. The ledger reports 117 capabilities, 45 partial or missing; four missing items are intentionally retired external automation interfaces. A partial row can mean an evidence gap, an intentional restriction, or actual development work. LinSCP remains experimental and is not ready for production transfers.

Desktop priorities reflect the requested portable executable and encrypted application-directory vault. Linux still needs WebKitGTK, Windows needs WebView2, and the application directory must be writable and trusted. Some temporary and integration state remains in the user configuration directory. Do not change directory permissions, add migration for unreleased vault files, or introduce a standalone CLI. Full backup and key/session interchange are distinct formats; OfflineOTP compatibility is not required for full backup.

## Recommended sequence

Each chunk is independently reviewable. Implement code where needed, add regression tests, update the relevant safety documentation and retain explicit limitations. Local mock/fixture success does not substitute for physical-device, real-server or independent security evidence. If an acceptance condition depends on unavailable hardware or an external reviewer, record it as outstanding rather than declaring it passed.

### Chunk 1 — Portable desktop startup and vault lifecycle

**Progress:** Windows native site editing, full backup/restore and password change now have a GUI smoke, and Linux has a native two-process vault contention regression. See [container validation](application-container-primitive.md). Cross-filesystem and cross-OS moves, Windows native multi-instance behavior and real power-loss scenarios remain unverified.

**Why:** Opening the executable is the primary desktop experience, but runtime dependencies and writable adjacent storage still constrain portability. Linux and Windows native setup, backup/restore and rekey are exercised in scoped CI smokes. Encrypted temporary vault files can remain after a crash.

**Work:** Exercise copied executables from paths distinct from working and config directories on Windows and Linux, including first setup, saved-site editing, restart, wrong/correct passwords, backup/restore and password change. Review writable/read-only directory errors, multiple instances, orphan encrypted stages and executable moves. If automatic cleanup is added, prove ownership and avoid deleting active or unknown files; otherwise report safe manual recovery. Check remaining config-root state and backup boundaries without claiming the entire app is self-contained.

**Done when:** Supported OS tests verify these workflows and file/parent permissions without elevation; errors preserve data and explain recovery; docs accurately state shared runtime dependencies, trusted/writable directory, and state that does not move with the executable. Note any native UI steps that cannot be run.

### Chunk 2 — Transfer failure and staging recovery

**Progress:** Queue and pre-queue drop staging now report cleanup failures separately from transfer outcomes, serialize retry/clear with cleanup, retain failed uploads for explicit retry, and release remote sessions when a row becomes cleanup-only. Partly filtered drop batches are refused. Linux service regressions cover injected file/parent errors, missing stages, cancellation, completed/failed uploads, shared batches, concurrent cancel/retry/clear, lock/restore and FTP/SFTP/S3 refusal paths; the shared GUI renders operation and cleanup diagnostics. Targeted tests passed in [run 46289961467](https://github.com/unsubstantiation/LinSCP/actions/runs/46289961467); a full service library run passed at the earlier implementation in [run 46288999448](https://github.com/unsubstantiation/LinSCP/actions/runs/46288999448). Tests are fixtures, not real-server or power-loss evidence. See [transfer safety](transfer-safety.md) for recovery and crash limitations.

**Why:** Partial transfers and cleanup failures can leave sensitive files or remote artifacts. Worker completion/cancellation, queued cancellation, tab closure and clear-finished all perform cleanup, while failed uploads can retain staging for retry.

**Work:** Trace ownership, shared drop directories, retry/clear and concurrent worker lifecycle before changing cleanup. Surface actionable cleanup failures without hiding operation results, deleting another task's data, or reporting a completed remote transfer as safely retryable. Retain legitimate failed-transfer retry staging and make clear/lock/restore interactions explicit. Extend interruption and ambiguous-publication handling where evidence shows gaps.

**Done when:** Fault-injected tests cover missing versus inaccessible stages, file and parent-directory errors, cancellation, completed and failed operations, shared directories, retries and clear; UI exposes operation outcome and cleanup diagnostics. Tests preserve existing FTP/SFTP/S3 safety refusals and do not claim atomic cleanup. Document recovery and any unaddressed crash artifacts.

### Chunk 3 — Conflict-safe remote editing and deletion

**Progress:** WebDAV/S3 editor reads and replacements use strong, server-enforced validators; Save As uses the destination's validator. FTP/SFTP and other protocols without conditional replacement are restricted to exclusive creation of new files. External-editor staged uploads use the same conditional policy and retain their buffers on conflict; active remote external editors must be closed before tab close or vault lock. Linux mock, full service, GUI and loopback WebDAV/S3 tests passed ([run 46331259364](https://github.com/unsubstantiation/LinSCP/actions/runs/46331259364)); the loopback WebDAV test also exercises encoding and interrupted recursive deletion. Server precondition enforcement, ETag reuse, ambiguous replies, crash recovery, real servers, Windows and physical devices remain limitations; see [editing evidence](synchronization-editing.md).

**Why:** Concurrent editing and interrupted recursive deletion can overwrite or remove data. Recursive delete remains nontransactional, and conditional editing depends on the server's enforcement of its protocol guarantees.

**Work:** Design end-to-end version tracking for WebDAV/S3 editor reads and saves using strong server-enforced validators, conditional reads and conditional writes where supported; handle missing, weak, stale or changed validators without an unguarded fallback. Decide and present an explicit policy for protocols without atomic conditional overwrite, including FTP/SFTP, and for Save As replacement. Preserve encoded text and permissions where supported. Improve partial-delete results and recovery instructions as needed.

**Done when:** Tests cover changes between read/stat/write, equal/coarse mtimes, deletion and recreation, unsupported or nonconforming conditions, create races, stale Save As, encodings and interrupted delete; exercise representative live fixtures as well as mocks. Document server-dependent guarantees, unsupported cases and ambiguous outcomes; do not describe checks as atomic where they are not.

### Chunk 4 — Backup portability and recovery

**Why:** The desktop container has atomic snapshot restore and protected-domain transactions; older legacy/Android paths use different recovery mechanisms. Existing portability documentation describes a non-durable selective merge, but that statement needs to be traced per backend rather than assumed to apply unchanged to the desktop container. Cross-OS restored-key authentication and Android interrupted recovery are not fully established.

**Work:** Map full backup and selective key/session import transactions separately for desktop and Android/legacy backends; clarify conflicts, publication uncertainty and external references. Address confirmed partial-merge or recovery gaps with failure injection, without automatic migration or changing file-format compatibility requirements. Test backup portability and restored SSH authentication across supported systems.

**Done when:** Per-backend tests cover wrong password, tampering, publication failure and interruption, conflicts, restart and original-data preservation; docs identify which paths are atomic and which require inspection. Real cross-platform/device results are recorded separately from fixture-only evidence.

**Progress:** Desktop transactions and legacy store-journal recovery are mapped in [backup portability](backup-portability.md), including staged-key and uncertain-publication limits. Linux and Windows host tests and restored-key authentication for both full backup and selective interchange in both OS directions passed. Packaged Android emulator tests passed backup/import/restart and force-stop recovery after key publication for both selective import and full restore; an unjournaled full-restore staging-file gap was fixed. Physical devices, third-party SSH servers and Android power-loss interruption remain open; process termination and fixture injection are not evidence of those conditions.

### Chunk 5 — Packaged IPC and connection security

**Why:** Static IPC policy and selected rendering tests do not establish resistance to hostile content or local processes; inline scripts mean CSP is not an XSS boundary. External viewer tunnel forwards are unauthenticated loopback ports. Proxy and Windows SSPI interoperability have incomplete real-world evidence.

**Work:** Threat-model packaged desktop and Android IPC, navigation and untrusted filenames/server responses; test active sessions, child processes and applicable local-process boundaries. Investigate viewer-forward exposure and proxy bypass/failure behavior; harden where a safe design is practical and explicitly document unavoidable trust assumptions. Test Windows SSPI and Kerberos edge cases where infrastructure exists; delegation remains opt-in and requires independent review.

**Done when:** Reproducible packaged tests cover relevant rendering and IPC entry points, proxy failure cannot silently bypass configured policy, and identified issues have tests or explicit mitigations. Independent review and production identity-provider tests remain open until actually performed.

**Progress:**

- Proxy policy fails closed: malformed explicit localhost settings and malformed, zero or out-of-range proxy ports are rejected instead of silently selecting a default, and Linux/Windows loopback tests exercise the ordinary and guarded WebDAV clients against a failing proxy and verify no direct target connection ([run 46345170515](https://github.com/unsubstantiation/LinSCP/actions/runs/46345170515)).
- The packaged Windows GUI now has the IPC entry-point check the Linux package already had: owner-only activation record, a single loopback listener, no routable listener anywhere in the process tree, no reply to unauthenticated HTTP or a wrong-token `ACTIVATE`, no usable endpoint after a forced exit, a fresh token after restart, and a second launch that hands off instead of opening another port ([run 46349575233](https://github.com/unsubstantiation/LinSCP/actions/runs/46349575233)).
- Atomically written private files on Windows carry their own protected owner-only DACL instead of inheriting their parent's, and shell-integration definitions no longer rewrite the permissions of directories owned by Explorer, Dolphin, Files or Nemo.
- Untrusted peer output is refused where it decides local state: listing names that are not a single file name cannot steer a recursive download or a script `get`, and RDP/VNC/SPICE tickets built from an endpoint that is not a plain `host:port` carry no viewer command, which the launcher also refuses to improvise. The external viewer forward is tested never to take a destination from the client's bytes.
- Packaged WebView navigation is confined to the application's own document: a URL predicate (bundled origin, same-origin `blob:` downloads, loopback only in a debug build) is registered as a Tauri plugin so it also covers the window declared in `tauri.conf.json`, a launch answer's `url`/`gateway` field became text instead of `window.open`, and the packaged Android WebView is driven through real `location.href` and `window.open` attempts that must leave the document, its transport and the single page target unchanged. Neither desktop engine exposes a channel into a packaged release build, which was probed rather than assumed ([probe run 46356111870](https://github.com/unsubstantiation/LinSCP/actions/runs/46356111870)). The Android smoke passed end to end with the guard in place ([run 46357101089](https://github.com/unsubstantiation/LinSCP/actions/runs/46357101089)), and the packaged Linux and Windows smokes plus both policy suites ran again on the hardened Windows harness ([run 46358255208](https://github.com/unsubstantiation/LinSCP/actions/runs/46358255208)).
- The packaged Android app listens on nothing while idle: no TCP socket under its UID at launch or after the smoke's transfers, tabs and vault work, attributed through `/proc/net/tcp` and `/proc/net/tcp6` because `/proc/<pid>/fd` cannot be read across UIDs on a device, with the adb-reversed fixture port as a positive control proving the tables were read and belong to somebody else ([run 46363650298](https://github.com/unsubstantiation/LinSCP/actions/runs/46363650298)). The signed release artifact gets the same listener assertion plus a refusal of any `webview_devtools_remote_<pid>` socket, since the inspection channel the smoke test drives is debug-only and its absence is what keeps a release WebView unscriptable from the device.
- Windows SSPI is tested to fail closed with no reachable KDC, and a hostile listing renders as inert text in the built page. Linux and Windows runs of the engine, protocol and platform suites passed ([run 46351035648](https://github.com/unsubstantiation/LinSCP/actions/runs/46351035648)).

Still open: production KDC/Active Directory and identity-provider testing, physical Android devices, hostile navigation inside a packaged *desktop* WebView (no inspection channel exists for a release build without shipping devtools, which would weaken the product), and independent review of delegated credential handling. Two emulator flakes remain, neither of them a product failure: a system ANR over DocumentsUI defeated the picker in [run 46354455022](https://github.com/unsubstantiation/LinSCP/actions/runs/46354455022) after every navigation and backup assertion had passed, and the picker now answers that dialog for its whole retry window; and the full-restore interruption window is timing-sensitive, missed in [run 46358255208](https://github.com/unsubstantiation/LinSCP/actions/runs/46358255208) and passed in [run 46357101089](https://github.com/unsubstantiation/LinSCP/actions/runs/46357101089). Evidence and trust assumptions are recorded in [IPC security](authentication-ipc-security.md).

### Chunk 6 — Android providers and sharing

**Why:** The emulator exercises one external-storage DocumentsProvider, not arbitrary providers or physical devices. SAF publication is not atomic and local/drop paths can buffer whole files. Share delivery is not transactional or exactly once.

**Work:** Add provider fixtures for opaque IDs, two granted trees, revocation, missing metadata, concurrent creators, large/over-cap data, interrupted operations and synchronization. Exercise incoming SEND_MULTIPLE and outgoing sharing with real resolver/receiver behavior; address measured memory and lifecycle issues. Keep explicit risk acknowledgement or refusals wherever provider guarantees are insufficient.

**Done when:** Emulator/provider tests cover edit, copy/move, transfer, sync, share, restart and cancellation failure paths with documented data outcomes. Record physical-device and third-party provider results separately; do not claim atomic publication or exactly-once delivery without a provider contract that actually supplies it.

### Chunk 7 — Desktop integration and interoperability

**Why:** Portable launch is covered more strongly than real OS drag delivery, URI handling, Wayland interactions, installed desktop discovery and third-party server compatibility.

**Work:** Test native drag/drop and URL registration/delivery with hostile input and consent; validate custom-prefix Make/CMake integration and registered CTest entries, plus interactive Wayland clipboard/scaling where practical. Run representative GUI/service workflows against real SFTP, FTPS, WebDAV and S3-compatible services, including transfer presets, ASCII conversion, proxy routing, cancellation and sync. Keep unsupported system-wide Debian installation clearly distinguished from the portable executable.

**Done when:** Supported platform/desktop/server combinations and test results are listed, with failures fixed or tracked. Fixture-only and untested combinations are explicit; portable operation does not depend on registering handlers or running an installer.

### Chunk 8 — Operational visibility and usability

**Why:** XML logging is best-effort and may silently lose errors; encoding, localization, terminal behavior, accessibility and Windows symlink privileges have incomplete real-world evidence.

**Work:** Surface log write failures without exposing secrets or claiming a transactional audit trail. Exercise editor/search encoding and binary refusal, shipped languages and accessible warnings, terminal/child-process behavior and native symlink errors. Validate XML with independent consumers if compatibility is a goal. Fix demonstrated defects and define bounded, actionable diagnostics.

**Done when:** Failure and redaction tests, GUI accessibility/encoding tests and platform-specific behavior are documented and pass where runnable. Human translation review, external XML compatibility and platform limitations are accurately separated from automated checks.

### Chunk 9 — Optional features and explicit scope decisions

Evaluate only after the core safety chunks or on demonstrated demand: recursive SCP D/E wire compatibility, broader language/plural/RTL support, guarded upload resume, multi-user/server deployment, experimental X2Go and external RDP/VNC/SPICE integration, and Android biometric/device-specific extensions. Each requires a separate threat model and acceptance tests before implementation. Do not relax safe resume refusals or imply that GUI-only LinSCP ships the retired CLI, .NET, PowerShell or external automation interfaces.

## Evidence and open constraints

- [Feature triage](feature-development-triage.md) and [ledger](upstream-parity.json) give capability-level mapping; [transfer safety](transfer-safety.md), [resume safety](transfer-resume-safety.md), [editing](synchronization-editing.md), [container](application-container-primitive.md), [backup](backup-portability.md) and [IPC](authentication-ipc-security.md) give scoped details. Some older inventories and historical audit findings predate fixes; trace current code before treating them as defects.
- Audit checks: `python3 tools/check_upstream_parity.py --list-gaps`, `python3 tools/check_shared_frontend.py`, `python3 tools/compile_translations.py --check`, and `python3 tools/check_ci_test_execution.py` passed. These are inventory/static checks, not runtime tests. Existing CI evidence is linked in the focused documents; it was not rerun for this audit.
- No open GitHub issues or pull requests were returned at audit time. Physical devices, production servers, desktop environments and independent reviewers may require resources outside CI.
