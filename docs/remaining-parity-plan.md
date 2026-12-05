# Remaining parity implementation plan

> **Scope:** Historical upstream and CLI references are retained for comparison; removed CLI interfaces are not planned for restoration.

Generated from [upstream-parity.json](upstream-parity.json); do not edit separately. It is a comparison with upstream, **not a completed parity claim**; the current product is GUI-only.

46 tracked capability gaps. Some require development, others require evidence or a scope decision; recording a plan does not satisfy its tests. See [feature development triage](feature-development-triage.md).

Regenerate with `python3 tools/check_upstream_parity.py --write-report`.

## scp.curl-file-transfer

**Area:** SCP · **Status:** partial

SCP single files use native SSH exec and scp -f/-t wire framing. Engine tests exercise file transfers and a tree walked file by file against a mock SSH/SCP server. The GUI adds protocol-specific safety refusals; engine tree-walk support does not imply every GUI SCP directory operation is allowed. SCP resume is refused. The historical CLI-dependent live suite does not run in the GUI-only distribution.

**Next:** Recursive SCP D/E wire streams are not implemented. They are deferred pending demonstrated product need and a design for untrusted records, containment, no-overwrite, symlinks, bounds, cancellation and partial-tree cleanup; no recursive stream or real-server GUI interoperability is claimed.

**Acceptance criteria:**

- [ ] If recursive wire SCP is prioritized, implement and test nested D/E streams with malicious-server, containment, interruption and live OpenSSH coverage without weakening GUI safety refusals.

## transfer.ascii-automatic

**Area:** Transfers · **Status:** partial

The ASCII mode converts the line endings, the binary mode keeps the bytes, and the automatic mode converts the files its mask names and leaves the others alone. A download is converted to the local native end of line unless '-eol=' names another one; an upload is converted to CRLF unless '-eol=' says otherwise. Fresh ASCII uploads can use server-enforced exclusive creation or an ETag precondition; acknowledged SFTP and FTP staged publication convert before staging; the FTP rename remains explicitly acknowledged as non-atomic and racy. live-dav's test_transfer_preset_drives_ascii_and_loads_with_the_site is cited as a pointer, not as evidence: that suite needs a `sshboss` binary this repository does not build, and every platform record flags it not runnable, so the preset-driven ASCII transfer it describes has not run anywhere. The conversion behaviour this row does claim comes from engine-sftp, engine-dav-ascii and engine-ftp-ascii. Both staged ASCII paths in the queue worker also apply the 'only if newer' filter before they convert, and both used to skip the comparison entirely when either timestamp could not be read, converting and transferring a file the filter was set to leave alone; they now refuse the item naming the file, the side that failed and the operating system's reason. The cases for that are the queue worker's own, and a key now exists that can cite them: `service-queue`. Three decide the filter - an unreadable timestamp refuses the item, a destination that is up to date still skips, a destination with nothing to compare still transfers - and the fourth reaches this row's ASCII upload site end to end through a session double whose upload panics if a byte moves, so it proves the guarded site is reached and refuses rather than that a server converted a file. They ran green at `0f42bca` in the Debian job's offline test step (run 46879969670, step 10), the Android job's workspace step on its Linux host (run 46879969702, step 10) and the Windows workspace run (46879969994); the fourth is new on this branch and has run nowhere. This workspace has no toolchain, so none of them has run here.

**Next:** Linux and Windows CI exercise exclusive and staged SFTP, staged FTP and ETag-conditional WebDAV ASCII uploads using loopback fixtures, including guard refusals. The Android job runs the same three fixtures on its host, so what it does not show is the device's own SAF path or a live third-party server. The upstream live WebDAV suite requires a CLI binary this GUI-only build does not ship.

**Acceptance criteria:**

- [ ] Exercise Android-device behavior where applicable.
- [ ] Cover remaining desired live-server behavior without depending on the removed CLI.

## transfer.filepart-resume

**Area:** Transfers · **Status:** partial

Downloads can stage in a `.filepart` file beside the destination and resume from that staging file. A mid-flight interruption test verifies the old destination remains untouched, the partial survives and the resumed download is published. SFTP and FTP guarded uploads do not provide this `.filepart` resume behavior; their acknowledged staged publication requires a fresh copy. The GUI verified-resume path compares the checkpoint against remote bytes before resuming and publishes without replacing an existing destination. Ordinary SFTP resume now compares an existing prefix before continuing or adopting a destination, and refuses unsafe, complete, or oversized existing stages rather than deleting them. Ordinary FTP resume also compares the saved prefix before modifying local files; FTP verification drains the full remote file with bounded memory and retains the control connection on mismatch. Ordinary WebDAV and S3 resumes compare the prefix under a strong ETag and use the same condition for the remaining download. Versioned S3 resumes additionally send the version ID and require the server to confirm it on HEAD and each conditional GET; versioned source deletion is refused. FTP/SFTP partial reuse is refused unless the user explicitly accepts best-effort resume for that transfer. The GUI warns that concurrent changes can corrupt the result, and the engine independently enforces the opt-in. Ordinary and GUI resume copy checkpoints into owner-restricted temporary directories and verify the copy; they do not mutate or publish the shared checkpoint, which remains after success or failure. Their pathname-based publication still requires a trusted destination directory and ancestors. ASCII-converted resume and complete or oversized direct partials are refused. The S3 versions dialog offers opt-in verified resume to a new destination, with version-scoped checkpoints; the Linux S3 service fixture exercises an older version, stale partial refusal, and no-overwrite behavior. Granted-folder resume remains unsupported. WebDAV conditional prefix and download responses must return the expected ETag; missing or mismatching tags fail before bytes are written. A Linux service fixture verifies refusal when a WebDAV server ignores If-Match but reports a changed tag. A packaged Android debug APK emulator smoke checks successful WebDAV resume, stale-prefix refusal, and refusal after the source changes while a task is paused; it verifies rejected checkpoints remain intact and no destination appears. The emulator also uses a disposable Paramiko SFTP server to confirm default refusal, successful explicit best-effort resume, and stale-prefix refusal without changing the checkpoint or publishing a destination. This does not make SFTP snapshots atomic. The packaged API 35 x86_64 Android emulator scenarios were rerun successfully with later code in branch run 46124619130; coverage is limited to the specific scripted provider and operations. live-sftp's three interrupted-transfer cases are cited as pointers, not as evidence: the suite needs a `sshboss` binary this repository does not build and every platform record flags it not runnable, so no run has staged a filepart through them. What this row claims instead comes from engine-sftp, engine-ftp-ascii, engine-conditional-resume, service, gui and the packaged Android emulator smoke.

**Next:** Linux and Windows loopback CI exercise stale FTP/SFTP/WebDAV/S3 prefixes and conditional WebDAV/S3 source changes. FTP/SFTP resume is best-effort only with explicit per-transfer approval: size/mtime checks cannot pin an atomic snapshot, and concurrent remote or local modifications can still corrupt a result. WebDAV/S3 conditional behavior requires a conforming server, and WebDAV endpoints that omit ETags on conditional GETs are refused; versioned resume is not available for Android granted folders. Resume publication still requires a trusted local destination directory and ancestors; a process with the same account privileges can modify the private stage or destination. Guarded SFTP/FTP uploads still cannot resume; physical Android devices, Android granted-folder resume, and live third-party server behavior remain unverified; the emulator uses a disposable SFTP fixture.

**Acceptance criteria:**

- [ ] Consider stronger protections for concurrent local and remote changes; FTP/SFTP cannot provide atomic snapshots and best-effort resume requires explicit consent.
- [ ] Implement safe resumable guarded uploads, or document protocol-specific refusals and alternatives.
- [ ] Exercise Android-device and relevant live-server behavior without the removed CLI.

## transfer.resume-modes

**Area:** Transfers · **Status:** partial

The internal interpreter parses automatic/on/off and per-transfer -resumesupport thresholds. Mock SFTP tests drive the interpreter through resume-off, a per-transfer off override, below/at-threshold staging, and an on-mode refusal when an existing unapproved checkpoint is present. They also verify an existing checkpoint is never altered. FTP/SFTP continuation without an atomic snapshot is refused by default; explicit per-transfer best-effort approval is required where exposed. The GUI-only distribution does not expose the historical script CLI. The packaged Android emulator exercises GUI SFTP resume with a disposable server: risk confirmation, explicit opt-in, successful continuation and stale-prefix refusal. live-sftp's test_option_resume_off_transfers_without_a_staging_file is cited as a pointer, not as evidence: the suite is argv-driven and needs a `sshboss` binary this GUI-only distribution does not build, so every platform record flags it not runnable and no run has executed that case. What this row claims comes from engine-script, engine-sftp and, on Android, the packaged emulator smoke.

**Next:** Linux and Windows host tests exercise option propagation and checkpoint preservation against a mock SFTP server; the packaged emulator additionally exercises the GUI resume safety path against a disposable Paramiko SFTP server, but the internal interpreter modes, physical devices and third-party servers remain unverified. The historical live-sftp suite requires a CLI binary this distribution does not build.

**Acceptance criteria:**

- [ ] Validate the supported GUI workflows and safety behavior on Android and against real servers; do not claim the removed CLI interface is shipped.

## transfer.presets

**Area:** Transfers · **Status:** partial

Named, per-site and rule-selected presets change transfer settings. The queue refuses an unreadable or malformed preset store and a missing site preset rather than silently using defaults; explicit preset opt-out bypasses the store, and site-level opt-out does not fall through to matching rules. The GUI distinguishes automatic matching from explicit manual opt-out, persists the selection, and keeps a missing saved preset visibly selected instead of silently switching it to automatic. Host service tests exercise filtering and refusals, while a packaged Android emulator verifies an explicitly named mask, deleted preset refusal, and mixed per-file automatic matching against a disposable WebDAV server. Explicit transfer settings override preset fields; untouched GUI defaults inherit them. Automatic matching evaluates each selected top-level item, combines filename and session rules, and prioritizes filename rules over session-only rules. Saved override markers retain explicit default-valued settings; old preferences infer non-default overrides. See docs/transfer-presets.md for precedence and migration. The packaged API 35 x86_64 Android emulator scenarios were rerun successfully with later code in branch run 46124619130; coverage is limited to the specific scripted provider and operations. live-dav's test_transfer_preset_drives_ascii_and_loads_with_the_site is cited as a pointer, not as evidence: that suite needs the retired CLI binary, every platform record flags it not runnable, and no run has executed it. The precedence this row claims comes from engine-script, service and gui, and from the packaged emulator smoke on Android.

**Next:** The packaged Android emulator verifies a named mask and mixed automatic-matching rules against the WebDAV fixture (run 46045911600). Per-site selection and every transfer setting are not exercised on physical Android devices or third-party servers. The historical live-dav suite needs the retired CLI. GUI manual transfer settings can override preset settings, and physical devices remain unverified.

**Acceptance criteria:**

- [ ] Exercise per-site presets and transfer-mode and permission settings on Android and against relevant live servers.
- [ ] Clarify and test precedence between manual settings and automatic preset values.

## sync.one-way

**Area:** Synchronization · **Status:** partial

One-way synchronization can preview and queue recursive uploads and downloads; host tests cover mock SFTP and loopback WebDAV. A packaged Android emulator covers synchronization in both directions through an external-storage DocumentsProvider and WebDAV.

**Next:** The loopback WebDAV upload and mock SFTP cases do not establish compatibility with production servers, other Android providers, or physical devices. Windows service evidence uses the mock provider; the live WebDAV case is Linux-only.

**Acceptance criteria:**

- [ ] Exercise one-way synchronization on production-like servers and other Android providers and physical devices.

## sync.keepuptodate-inotify

**Area:** Synchronization · **Status:** partial

Keep-up-to-date uses filesystem notifications with polling fallback for native roots and polls granted Android folders. An event received during the initial pass is retained so a subsequent pass can discover changes not in its initial snapshot.

**Next:** Linux and Windows host tests exercise native watcher and fallback; the packaged Android emulator exercises interval polling and cancellation with the external-storage provider. Other providers, physical devices and broader live-server behavior remain unverified.

**Acceptance criteria:**

- [ ] Exercise long-running watcher and polling behavior with other providers, real servers and physical devices.

## sessions.site-manager

**Area:** Sessions/configuration · **Status:** partial

Stored sites can be saved, renamed (including nested folders), filtered, sorted by name or last-connected timestamp (last_used), opened, removed, exported and imported. A packaged Android emulator exercises nested folder and site rename, conflict refusal, reconnection with retained credentials, scoped site/folder deletion and persistence of deletions after restart against a WebDAV fixture.

**Next:** Android emulator coverage now includes rename, connection and site/folder deletion through the packaged app, but not site import/export, filter/sort interaction or physical devices. Linux and Windows exercise the service and GUI with host tests.

**Acceptance criteria:**

- [ ] Extend the packaged Android smoke to the two behaviours it does not drive yet: site import and export, and filter and sort interaction in the site list.
- [ ] Physical devices remain outstanding - an emulator run is not evidence about a device's own storage or lifecycle (chunk 11).

## sessions.password-at-rest

**Area:** Sessions/configuration · **Status:** partial

The native service encrypts saved session metadata in an authenticated vault envelope and encrypts site secrets with a data key wrapped in sessions.key by the local password vault. A locked vault refuses access. On Windows the configuration directory is additionally owner-only: ensure_private_dir applies D:P(A;OICI;FA;;;OW), inherited by children. Legacy compatibility does not imply that the retired CLI or Python client can read the current vault format. A packaged Android debug APK emulator test checks setup, Keystore envelope and sealed site metadata, explicit lock, process restart, wrong-password refusal and successful reconnection using recovered saved credentials. The emulator also independently corrupts the Keystore-wrapped key and sealed site store, verifies unlock and save refusal, compares both on-disk files byte-for-byte after each failure, and reconnects after restoring the originals. The two live-sftp interoperability cases - a password encrypted by the retired Python client opening the core, and one stored by the core decrypting in Python - are cited as pointers, not as evidence: the suite needs a `sshboss` binary this distribution does not build and is flagged not runnable on every platform, and the client it would interoperate with is retired in any case. A connection that uses a vault key does not decrypt it in memory alone: the key or certificate is written into a private stage directory for the duration of the connection and removed afterwards, so plaintext material at rest is deliberate and bounded by that removal. The removal is no longer absorbed - every one of them was a discarded result in a Drop or on an error path, where there is no caller left to answer - so the engine records the path and the operating system's reason and the service reports it as an error in the application log on the next call the page makes, because the vault looks locked and the session looks closed either way and nothing else would name the file. Material that is already gone is not reported, so a stage another process's recovery scan took adds no line, and a stage directory is reported only while something is still inside it, so an empty directory left behind is not called decrypted key material, and recover_abandoned_vault_material at the next vault unlock is still what reclaims a stage left by a process that died. The removal is no longer conditional on the coordinator that serializes stage creation, recovery and deletion either: it sat inside that lock's `if let Ok(..)`, so a coordinator that could not be taken - a stage root that could not be created, or a `.coordinator.lock` somebody replaced so the no-follow open refuses it - left the decrypted material in place and reported nothing, the report being inside the same block. The stage's own ownership lock is still held at that point, so no recovery scan and no new owner can be looking at the directory and the removal needs no coordination; only the empty lock file's deletion does, and a lock left behind is what the next recovery pass takes. What this row claims comes from service on Linux and Windows, platform-windows-acl on Windows, and the packaged emulator smoke on Android. The vault key store's sidecars join the same report: a public key or label file that cannot be written after the key itself is stored is recorded with its reason and said once as an error-level line, instead of leaving an entry that shows no fingerprint and is listed by its file id.

**Next:** Linux and Windows host tests cover vault sealing, reopen, wrong-password and tamper refusal and preservation, migration, and redaction. The Android emulator covers setup, lock, restart, wrong-password refusal, Keystore wrapping, separate key and site-store corruption refusals with file preservation, and saved-site credential recovery. Physical-device behavior and compatibility with retired Python/core clients remain unverified; the old live-sftp suite requires a CLI binary this distribution does not build. The stage-material report is pinned by two cases that run in every job - `material_that_cannot_be_removed_is_kept_for_the_service_to_report` records a path that cannot be removed once with its reason and shows that taking the record empties it, and `a_leftover_decrypted_key_is_reported_once_in_the_user_log` turns one into a single error-level line naming the file. Until these keys existed no row could cite either file, which is why this paragraph used to say the report had run nowhere. What they cannot pin is a filesystem refusing a removal it is entitled to make on a real host, or that a user sees the line before the 500-entry ring moves on. `a_stage_dropped_without_a_coordinator_still_removes_its_material` runs too, and retargets the stage root under a regular file to make the coordinator fail because no runner can make the real one unreadable; what it cannot pin is a tampered `.coordinator.lock` on a host that is actually being attacked.

**Acceptance criteria:**

- [ ] Exercise vault lifecycle and tamper refusal on physical Android devices, including different Keystore implementations.
- [ ] Only claim compatibility with historical Python/core clients if the actual current encrypted vault format is tested with them.

## sessions.proxy-settings

**Area:** Sessions/configuration · **Status:** partial

Upstream proxy setting names are applied by open and stored with a site; both SOCKS5 and HTTP CONNECT proxies carry live SFTP sessions and refuse bad credentials. A proxy method the protocol cannot run, and a proxy without a host, are refused when they are set rather than dropped.

**Next:** What no host test can produce is the live half: a session carried through a real SOCKS5 proxy and a real HTTP CONNECT proxy, with a wrong proxy credential refused end to end. The retired live-sftp cases described that and need a `sshboss` binary this repo does not build; the dialer-level behaviour behind it - the handshake, the refusal to run unauthenticated or to accept a downgrade, the rule that a failed proxy never falls back to a direct connection, and the policy built from the stored names - is cited here from cases that run on all three platforms.

**Acceptance criteria:**

- [ ] Carry a session through a real SOCKS5 proxy and a real HTTP CONNECT proxy against a third-party server, and refuse a wrong proxy credential end to end (chunk 10).
- [ ] Observe the same on a physical Android device, where the proxy and its credentials are the device network's (chunk 11).

## sessions.rawsettings

**Area:** Sessions/configuration · **Status:** partial

'open' and 'savesession' take '-rawsettings' with upstream's names: the proxy settings (ProxyMethod, ProxyHost, ProxyPort, ProxyUsername, ProxyPassword, ProxyTelnetCommand, ProxyLocalCommand, ProxyDNS, ProxyLocalhost, ProxyExcludeList), the FTP engine's policy (FtpPasvMode, FtpForcePasvIp, FtpUseMlsd, FtpAccount) and the TLS policy (Ftps, MinTlsVersion, MaxTlsVersion, TlsCertificateFile, TlsCertificateKeyFile, CaCertificateFile, CaCertificateDir, PinnedPublicKey). A name or value outside that set is refused by name before any connection, so a setting is never stored and then dropped at open time, and 'savesession' writes what it applied under the keys a saved site reads back.

**Next:** The accepted set the notes list is asserted name by name now: each of the twenty-two settings is applied and found under the key the connection reads, so dropping a name from the parser fails a suite instead of quietly narrowing what a stored session can carry. What no case of this row drives is a session that connects with those values in force - the CA directory and the client key are read at connect time, not when they are applied. The retired coverage is not a route: live-curl needs a `sshboss` binary this repo does not build and UnitTest.cpp has no build target, so neither can ever be cited.

**Acceptance criteria:**

- [ ] Met: every setting the notes list is named in one case that applies it and finds the key it lands under, so the accepted set is the tested set and a dropped name fails a suite.
- [ ] Keep the refusal explicit at both ends: an unsupported name and an invalid value are refused before any connection, and 'savesession' writes only what it applied.

## security.proxy-isolation

**Area:** Security/authentication · **Status:** partial

The current Rust proxy tests reject a no-auth downgrade when SOCKS credentials are configured and confirm a refused HTTP CONNECT is not retried directly. A loopback mock SSH bastion test checks independently pinned jump authentication, rejects unauthenticated and wrong-password local SOCKS clients, and uses reqwest successfully through the authenticated relay. Linux and Windows passed GitHub Actions run 46108545284; proxy bypass is evaluated on the actual network hop and loopback detection requires a real loopback IP. User-configured localhost and exclusion bypasses are intentional. Historical live-sftp and live-dav tests below require a retired binary and do not supply current evidence.

**Next:** Isolation is asserted at the dialer, on every platform: a proxy that fails never connects directly, an unauthenticated relay is refused and a downgrade to no-auth rejected, the forward relay passes only what was asked for, and an invalid policy fails closed instead of choosing bypass or a default port. What remains is isolation observed end to end - traffic through a real SOCKS relay and a real HTTP CONNECT proxy with the bypass list honoured against a third-party server - and on a device's own network. The retired live-sftp and live-dav cases described that and need a `sshboss` binary this repo does not build.

**Acceptance criteria:**

- [ ] Run the isolation regressions against a real proxy and a third-party server, including a bypass-list entry that must not be proxied and a wrong credential that must not fall back to a direct connection (chunk 10).
- [ ] Repeat the bypass and failed-proxy regressions on a physical Android device (chunk 11).

## security.gui-api-token

**Area:** Security/authentication · **Status:** partial

Static configuration tests verify that packaged capabilities do not grant remote origins and that CSP connect-src names only Tauri IPC; inline scripts remain permitted and this is not a runtime IPC-isolation proof. The native GUI calls the service in-process through Tauri IPC rather than a separately configured local HTTP API. The webview has access to privileged commands: content injection in it could drive the service. The page escapes tab and transfer text, binds tab-close actions without interpolating IDs, rejects malformed queue IDs, and validates numeric progress before inserting it into markup. These defenses do not establish isolation from other local processes or rule out other injection paths. A packaged Android debug APK emulator test checks a hostile-looking filename returned by the real native IPC listing, plus injected malformed tab and transfer-queue data, renders as inert text in the WebView. An idle packaged Linux GUI was checked via procfs in CI: it owned only its private loopback activation listener, whose record had private permissions; an HTTP request and a wrong activation token received no reply. This is a point-in-time process-level smoke, not proof about child processes, every runtime state, same-user access or Tauri IPC isolation.

**Next:** The idle Linux package smoke now audits the application's process tree as well as its own pid: the window must own exactly one listener and it must be the private loopback activation socket, unauthenticated HTTP and activation must be answered with silence, and every descendant the window spawned may listen on the loopback interface only - a helper reachable from another host fails the run. The step samples that tree for three seconds as well as at the idle moment, so a listener a child opens just after the window appears is caught. The walk is exercised against real sockets as well as a synthetic `/proc`: a real child that binds a routable address fails the run, one on loopback is reported, and a window that owns a second listener of its own is refused. That last pair found a defect the synthetic cases could not: a peer that kept the connection open without answering made the refusal check crash on a timeout instead of counting silence as silence, which is what the live case produced the first time it ran - and a case pins the other direction, that a peer which does answer is still a failure. What this does not establish is IPC isolation: a same-user process can still read the activation record and command the window, an active session's own sockets are only observed for those three seconds, and nothing audits Windows or Android this way (the Android smoke checks the app's own listeners but not a tree). The Android WebView smoke covers file-pane rendering from a real IPC listing and injected tab/queue data; neither establishes IPC isolation. Desktop GUI rendering cases use jsdom with a mock backend. Other rendering surfaces, untrusted web content and physical-device behavior still need security validation.

**Acceptance criteria:**

- [ ] Exercise packaged desktop and Android IPC boundaries, including attempts from untrusted web content and local processes.
- [ ] Audit the remaining untrusted-data rendering surfaces, and extend the tree audit to a session that is actually transferring rather than the first seconds of an idle window.

## security.gssapi-and-tunnels

**Area:** Security/authentication · **Status:** partial

SSH jump-host support is tracked separately under security.ssh-jump-hosts. The current Rust SSH transport uses russh's gssapi-with-mic bridge and a system Kerberos context provider: Linux dynamically loads libgssapi_krb5 and Windows loads SSPI from System32. Android has no system provider here. GSSAPI authentication can be attempted when a provider is available; delegation is opt-in. GSSAPI key exchange is not implemented and explicit requests fail closed. The historical isolated MIT KDC and cross-realm cases in LiveSftpTest.py require the retired sshboss CLI and are not runnable against the shipped GUI-only distribution. Windows SSPI loader/context construction has a platform unit test, but that does not establish successful Kerberos authentication. GUI and service-tabs tests cover settings and capability/refusal policy, not a live KDC exchange. Three of the suites Linux cites here run nowhere and are pointers, not evidence: unit's TestSshJumpSettings and TestSocks5Helpers have no build target at all, and live-sftp's six GSSAPI cases and live-tunnel's eight jump cases need the retired `sshboss` binary, so all three are flagged not runnable on every platform and no run has executed them. The rest of what this row claims comes from engine-script and service-tabs, and from gui's three gap-and-hint checks - which is all Windows cites and all Android cites. The live exchange this row does have is engine-kerberos: the Debian job's isolated-Kerberos step builds a disposable loopback MIT realm and an OpenSSH server that accepts GSSAPI only, then runs the #[ignore]d case that refuses a missing cache and a wrong service principal before authenticating mutually, with delegation off by default and on only when the session asks for a forwarded TGT. That is Linux alone, in one fixture realm: no verified jump, no cross-realm trust and no expired ticket ran anywhere.

**Next:** An isolated Linux MIT KDC and OpenSSH fixture now tests the current russh path with a missing cache, wrong service principal, successful mutually authenticated login, default-off and opt-in delegated credentials, in GitHub Actions run 46108545284, and it still runs: the fixture is cited as engine-kerberos, and the Debian job's `Exercise isolated Kerberos and SSH delegation` step succeeded in master run 46418895501, where the same job later failed at the live-protocol step. Expired tickets, cross-realm trust, production KDC behavior and Windows SSPI end-to-end authentication remain unverified. Android has no provider; GSSAPI key exchange and jump-host GSSAPI are unsupported; independent delegation security review remains open.

**Acceptance criteria:**

- [ ] Port isolated-realm and cross-realm GSSAPI tests to a supported service or Rust harness; exercise Linux principal selection, missing/expired credentials, mutual authentication and default-off versus opt-in delegation with no silent skips.
- [ ] Exercise the existing Windows SSPI provider end to end against an AD or Samba KDC, including failures and delegation policy; address any implementation gaps before claiming Windows Kerberos interoperability.
- [ ] Obtain an independent security review of delegated TGT handling and validate production KDC behavior; decide separately whether unsupported GSSAPI key exchange is in product scope.

## security.gui-account

**Area:** Security/authentication · **Status:** partial

The shipped native service is single-user and does not implement account login, per-user isolation, CSRF sessions, or a home-directory jail. GET /api/login reports accounts disabled, POST /api/login refuses, and logout is a compatibility no-op, even if a legacy accounts.ini is present. The backup preserves that file but does not enable accounts. Do not expose this dispatcher as a multi-user server or rely on it to isolate mutually untrusted users; use separate OS accounts and an appropriate security boundary.

**Next:** The former server-deployment account system is not shipped. Host tests establish the native compatibility responses and lack of an account authorization gate; they do not test a server, per-route isolation, or Android device behavior.

**Acceptance criteria:**

- [ ] If multi-user server deployment is desired, first define its security boundary and restore or replace account authentication and authorization, including per-route negative tests and isolation. Otherwise retain the explicit single-user limitation.

## gui.native-path-drop

**Area:** GUI · **Status:** partial

Native Tauri drops register a numeric transformCallback ID and carry physical pointer coordinates for CSS-pixel pane hit-testing; jsdom exercises that event contract and right-pane routing; missing coordinates fall back to the focused pane. In the native window the hand-off is a single emit and nothing else: a window with dragDropEnabled consumes the drop before the page's own handler can run, so the emit is the whole delivery, there is no retry, and the service's broadcast channel is not a fallback because nothing subscribes to it. A refusal there used to be discarded, which meant a user dropped files and nothing happened with nothing anywhere to say so; it now writes the reason and the number of paths to the window process's stderr - not the paths themselves, since a desktop window's stderr can end up in a session journal and what the user dragged is not the process's to publish. stderr is a weak channel for a window nobody started from a terminal, so this makes the failure findable rather than visible, and the drop is still lost. The backend treats source_paths as authoritative instead of duplicating source_path, and rejects top-level names with surrounding whitespace rather than silently renaming them. Native filesystem upload drops, including a single file, stream to private bounded per-drop staging; errors remove the whole batch. Local file copies and SAF-URI drops can still read a whole file into memory. Android sharing instead stages content URIs and publishes one shell-upload manifest per file. Pending paths survive a failed manifest write and process restart, and concurrent manifest consumers claim by rename. Shared items are queued through /api/shell/consume, not the native-drop conflict dialog; refusals are reported and consumed refusals are not retried automatically. The packaged emulator test uses an explicit SEND of a granted external-storage document, forces publication failure, restarts the process, and verifies the recovered manifest and bytes; it also checks partial staging cleanup after an invalid second URI. This is not an exactly-once guarantee; see docs/native-android-integration.md. Windows final-review run 46124619141 passed an isolated Explorer action smoke; it did not exercise a real OS drag. Chunk 9 added no drop on any desktop surface, and this row's evidence is unchanged in kind. The only real window a chunk-9 script found - under Xvfb with openbox, attributed to the prefix executable through /proc/<pid>/exe - was opened by a delivered sftp:// URI, so it belongs to desktop.scheme-handlers; nothing was dragged into it and it is not cited here. A real drag therefore stays device-only: it needs a person pulling paths out of a file manager into the native window on a running desktop, which no runner in this repository provides.

**Next:** Real desktop OS drag delivery, Android share-sheet resolution and SEND_MULTIPLE, upload conflict behavior, files larger than memory and physical devices remain unverified. So does the hand-off failing: no case can make a webview refuse an emit, and no desktop run has dragged anything into a real window, so the warning that now exists has never been produced. Whether a failed drop should be recoverable rather than reported - through the pending shell-upload manifest the file-manager action already uses, which would lose the pane the user aimed at, or through a retry - is an open decision and not a small one. The share hand-off is not transactional or exactly once; local and SAF drop copies may buffer complete files.

**Acceptance criteria:**

- [ ] Drive a real WebKit/GTK drop onto the native window and show the queued task names the dropped paths (the shell's `dragDropEnabled` handler cannot be exercised by jsdom).
- [ ] Exercise the existing generated Android SEND/SEND_MULTIPLE filters end to end with a shared file, including the conflict question and queue entry.
- [ ] Prove a dropped folder larger than memory is staged without holding it in the page, and that a partial staging tree is removed when the queue refuses the drop.

## editing.encoding-policy

**Area:** Editing/search · **Status:** partial

The browser editor and search enforce UTF-8 text and reject binary files, while CLI 'edit -eol=lf|crlf' normalizes line endings before upload.

**Next:** The pre-upload line-ending policy has a case that needs no editor, no shell and no server, so Windows cites it beside the refusal path and the page's encoding metadata; the three end-to-end cases are still #[cfg(unix)], because their editor double is a shell command, so nothing on Windows drives a download, an edit and an upload as one round trip. Nothing here drives a real edit round trip against a server either; the retired live-sftp and UnitTest.cpp cases that described one need a `sshboss` binary this repo does not build and have no build target respectively.

**Acceptance criteria:**

- [ ] Met: a normalization case that needs no shell editor double, so the pre-upload line-ending policy is cited on every platform; the end-to-end round trip stays unix-only and says so.
- [ ] Exercise a real edit round trip - download, edit, upload with a chosen encoding and line ending - against a third-party server (chunk 10).

## automation.command-interpreter

**Area:** Automation · **Status:** partial

A running instance publishes an authenticated loopback channel (`<config dir>/.instance-ipc`, a 0600 record of address and 64-hex token) that accepts `REQUEST <token> <base64 envelope>` and answers `OK <status> <base64 payload>`. The envelope is the one the page sends, so a script reaches the same routes the window reaches, through the same guards. Above the envelopes there is now a vocabulary: `crates/sshboss-service/src/automation_script.rs` resolves a line such as `list-remote tab=7 path=/photos` to the request it names, `POST /api/automation/run` parses a whole script before running any of it and dispatches each line where the page's own request goes, and the desktop host waits on the asynchronous dispatcher, so the channel carries session routes rather than only the local ones. Protocol and threat model: docs/automation-channel.md.

**Next:** The vocabulary is a fixed list of sixteen actions and a flat `key=value` argument list: there are no variables, conditionals, loops, includes or output piping, and no way for a script to name an action the service has not listed - which is the point of it, but it also means a new route is scriptable only by editing this program. There is no standalone interpreter binary, so a script runs inside the application it talks to and not from a shell. The Windows harness still does not run a session-backed route: it proves the envelope and the vault write, and the session half is proven by the service's own cases (`the_channel_carries_a_session_round_trip`, `an_automation_envelope_reaches_a_route_that_needs_a_session`) rather than by a packaged window dialling a server. One wrapper execution on a host with its runtime remains the row's other acceptance, and no run of the current workflow has recorded it.

**Acceptance criteria:**

- [ ] Run one of these actions through a shipped wrapper against a packaged instance, recorded against a run.
- [ ] Add a variable or an include only with a case that shows what a script does when it is wrong, since the vocabulary is closed on purpose.

## automation.literal-gui-command

**Area:** Automation · **Status:** partial

Every action the page can take is an API envelope, and the automation channel dispatches that envelope unchanged (docs/automation-channel.md). A literal name now resolves at run time: `automation_script::ACTIONS` maps sixteen action names to the method and route that perform each, `parse_line` turns `open-tab session='{...}'` into the request, and `POST /api/automation/run` runs the result through the same dispatcher the page uses, so a name is a demand on the API and not a second, privileged path.

**Next:** What a name means is still a route, not a GUI gesture: there is no way to express "press this button" beyond the route the button posts, and no case per action against a session-backed route on a packaged instance - the vocabulary's own cases prove that a line becomes the request the service dispatches, and the service's cases prove the routes answer. The name list is exercised as a whole (every entry must be a route the service dispatches, and the document and the resolver must be the same list) rather than one case per name, and aliases, abbreviations and argument completion are not implemented. The prior acceptance asked for a name to be resolved only when a script is shown to need it; that was decided in favour of resolving names, and what is left is the per-command evidence.

**Acceptance criteria:**

- [ ] One case per action that dispatches it against a fixture and asserts the route's own answer, not only that the name resolves.
- [ ] Aliases, abbreviations and completion are not planned; a caller that needs them can resolve the name itself from the documented list.

## automation.xml-action-log

**Area:** Automation · **Status:** partial

The optional GUI XML action log uses SSHBoss's own urn:sshboss:session:1.0 namespace, declared by docs/sshboss-session-1.0.xsd, and operation-shaped elements whose design follows the pinned upstream emitter; the namespace names this writer, so a consumer of the inherited format is not served by it - that is what automation.upstream-xml-compatibility records as unimplemented. Queue and direct GUI records serialize with one in-process lock per complete record; a transfer does not hold the lock across network awaits. Incomplete existing logs lacking the expected closing tag are preserved rather than overwritten; preview reads a bounded tail. Tests validate interleaved GUI and queue records against the project-authored pinned schema on Linux. The standalone -xmllog CLI is not shipped. A record that cannot be written no longer vanishes: the logger keeps the first reason, censored like every other diagnostic, the service reports it once per configured log path in the application log the page reads, and a queue task's reason is drained when the page lists transfers because the queue has no log of its own; the header is no longer marked written before it is on disk, so a failed header is retried. That reporting has a case on each side now, and both ran: the queue keeps the first reason a dropped record left (`service-queue`), and the service reports it once, into the log the page reads, when the page next asks for the queue and not before (`service`). They ran green at `0f42bca` in the Debian job's offline test step (run 46879969670, step 10) and the Windows workspace run (46879969994), and the Android job's workspace step runs the queue case too on its Linux host; the two runs that are red at that commit failed in the .deb job's native-session-editing step and the Android emulator step, not in these. See docs/remaining-parity-priorities.md for supported scope and failure boundaries. Focused Linux/Windows Rust tests and Linux GUI plus live WebDAV schema checks passed in branch run 46123944392. Full Linux final-review checks including loopback WebDAV and schema validation passed in run 46124619208. Windows full workspace tests passed in final-review run 46124619141.

**Next:** The XML action log is written in SSHBoss's own `urn:sshboss:session:1.0` namespace and validated against `docs/sshboss-session-1.0.xsd`, which is derived locally from the pinned upstream emitter - the element shape is that design, the identifier is this program's. Linux live WebDAV upload/download and GUI service samples are schema-checked; other real-server operations and Android schema behavior remain unverified. Logging stays best-effort in the sense that matters to the operation - a record that cannot be written never fails it - and the report of a dropped record runs in every job that runs the service suite: `a_queue_record_that_cannot_be_written_reaches_the_same_user_log` drives an unwritable path, asserts nothing is said until the page asks for the queue, asserts one error naming the reason, and asserts a second poll does not repeat it. What no case can produce is a process that dies between an operation and its record - that still leaves no reason anywhere - and concurrent external writers, crashes and I/O failure can still cause loss or malformed logs. The log is not a tamper-proof audit trail: its owner and any administrator can edit, truncate or redirect it, including through the preference that names the path. Secret redaction is not exhaustive.

**Acceptance criteria:**

- [ ] Validate additional supported GUI operations and failures against real protocol fixtures and independent consumers, in this program's own namespace.
- [ ] Exercise the failure report on a desktop host and on Android where applicable - the queue's drained reason and the per-path deduplication - while crash and interprocess handling stay open, and the log is never treated as a reliable audit trail.

## automation.dotnet

**Area:** Automation · **Status:** partial

automation/SshbossAutomationClient.cs implements the same channel for .NET: `AutomationClient.Send(configDir, method, path, bodyJson)` (docs/automation-channel.md).

**Next:** No session-backed automation has been exercised: the harness reads `/api/status`, sets the vault up through one client and reads that state through the other, so a route that needs a live session, a grant or a remote server is still unproven through this channel. The channel itself has two runs: Windows run 47466723414 on master `5aadf51` passed the step, and 47480044437 on `add6ce9` reached the module's `/api/status` read and then failed at the vault-setup POST, with an annotation that named only the exit code because the step's log is on a blob host. The harness now reports the service's own status and payload, retries only a `Configuration is busy` answer against a deadline, and points the reader at the `status=`/`vault=` lines, so the next run says why. The cases that pin that wiring are `tools/tests/test_automation_wrappers.py`, which no row named until this branch. The suite runs on the Linux job only, so this row does not claim a Windows observation by it: what it holds is the wiring, and the step itself ran there and failed.

**Acceptance criteria:**

- [ ] Exercise one authenticated, session-backed route through each client and cite the run.
- [ ] Re-cite the harness step when a later master run covers the vault write as well as the read.

## automation.powershell

**Area:** Automation · **Status:** partial

automation/SSHBoss.Automation.psm1 implements the channel in PowerShell: read the endpoint file, present the token, send one base64 envelope, decode the reply payload (docs/automation-channel.md).

**Next:** No session-backed automation has been exercised: the harness reads `/api/status`, sets the vault up through one client and reads that state through the other, so a route that needs a live session, a grant or a remote server is still unproven through this channel. The channel itself has two runs: Windows run 47466723414 on master `5aadf51` passed the step, and 47480044437 on `add6ce9` reached the module's `/api/status` read and then failed at the vault-setup POST, with an annotation that named only the exit code because the step's log is on a blob host. The harness now reports the service's own status and payload, retries only a `Configuration is busy` answer against a deadline, and points the reader at the `status=`/`vault=` lines, so the next run says why. The cases that pin that wiring are `tools/tests/test_automation_wrappers.py`, which no row named until this branch. The suite runs on the Linux job only, so this row does not claim a Windows observation by it: what it holds is the wiring, and the step itself ran there and failed.

**Acceptance criteria:**

- [ ] Exercise one authenticated, session-backed route through each client and cite the run.
- [ ] Re-cite the harness step when a later master run covers the vault write as well as the read.

## desktop.scheme-handlers

**Area:** Desktop integration · **Status:** partial

The GUI can parse a manually pasted session URL through /api/session/url, including FTPS variants and escaped paths. Invalid URL diagnostics do not echo input, because URLs may contain credentials. The Debian desktop entry advertises selected transfer URI handlers and passes a URL to the native launcher. Cold launches and authenticated running-instance delivery place URLs in a bounded in-memory queue, and the main window offers them for explicit review without connecting automatically. URL text is not stored in the instance endpoint file or printed in argument Debug output. Split URL arguments cannot invoke one-shot actions. Windows users can opt in to per-user URL registration without changing existing defaults; Windows Settings selects the handler. Registry tests use isolated keys, and Windows CI drives install and uninstall through the built binary. Linux and Windows platform tests cover authenticated delivery, bad-token refusal and queue limits; jsdom covers modal deferral and review. A local GIO test selects an isolated XDG default and launches the installed custom-prefix entry with an escaped URI; its executable is a capture stub, not the real GUI. See docs/native-android-integration.md for the remaining boundary. Delivery now has a headless end-to-end shape on Linux: from an installed custom prefix, tools/desktop_uri_smoke.sh builds the prefix's mime cache, registers the entry as the default for x-scheme-handler/sftp, reads that selection back, and delivers the URL twice - once naming the entry (`gio launch`) and once through the selection alone (`gio open`) - requiring each time that the window's /proc/<pid>/exe is the prefix's own executable. What that is not: a session with the user's own defaults, a file manager or a compositor choosing, an xdg-open path, or anything on Windows or Android. The step has not run in a workflow yet. The surface that runs in is named here because chunk 9 asks for it: `xvfb-run -a` with openbox, so X11 with a window manager and no compositor, entered by a script that waits for `xprop -root _NET_SUPPORTED` before it delivers anything. No Wayland compositor and no desktop environment takes part; the headless Weston launch later in the same job is the Wayland side, and it proves a window under a compositor without delivering a URI to it. The choice a real user's desktop would make - their own default handler, a file manager or compositor resolving the scheme, and the confirmation and host-key dialogs a hostile URL provokes - stays device-only.

**Next:** The Debian entry declares transfer URI handlers and the native launcher offers URLs for review. Selection and delivery through the desktop's own database are asserted headlessly on a custom prefix - the mime cache lists the entry, the database makes it the scheme's default, and both a named launch and an unnamed `gio open` end in a window that /proc attributes to the prefix's executable - and that step has run: run 47466723284, steps 17 and 18, green against both the Make and the CMake prefix installs. What remains is the desktop session's own defaults, because a runner is not a desktop with the user's choices. Android deep links and comprehensive untrusted-URL security validation remain unverified; Windows registration is opt-in rather than a default change.

**Acceptance criteria:**

- [ ] Validate end-to-end URI delivery and default selection on real desktops, including untrusted URLs, credential handling, confirmation and host-key validation; implement registration on other intended platforms.
- [ ] Test launching a registered URI through the actual desktop or device.

## desktop.launcher-prefix

**Area:** Desktop integration · **Status:** missing

Not applicable to this distribution: the native GUI embeds its frontend and its engine in one executable, so there is no separate core to locate beside a running binary and no source tree to find from a build directory. The launcher lookup this row described has nothing to look up, and the CSV column that matched upstream's row is recorded as absent rather than empty. What remains of the subject is owned elsewhere: platform.make-linux and platform.cmake-linux cover the desktop entry naming the runtime prefix and a launch without a PATH lookup, and desktop.scheme-handlers covers handler selection.

**Next:** A separate-core launcher is not a behaviour of this product, and no case of this row can ever run: the Python cases that drove it need the retired CLI. This is an exclusion, not debt; the prefix behaviour that does ship is cited by the installer rows.

**Acceptance criteria:**

- [ ] No restoration is planned for the GUI-only distribution.
- [ ] Validate desktop menu discovery and scheme-handler selection from a custom-prefix install under platform.make-linux, platform.cmake-linux and desktop.scheme-handlers, which cite runnable cases.

## desktop.wayland-session

**Area:** Desktop integration · **Status:** partial

The Linux platform detects Wayland from nonempty WAYLAND_DISPLAY or XDG_SESSION_TYPE=wayland, then X11 from nonempty DISPLAY, otherwise headless. The native Tauri/WebKitGTK GUI is launched directly by the desktop entry. The Wayland compatibility suite checks source shape, not compositor behavior. The old C++ console and browser launcher are not the shipped GUI. The pure environment classification test ran on Linux in branch run 46120074371. An installed Debian package was launched on a real headless Weston compositor with DISPLAY unset and GDK_BACKEND=wayland; the test observed a SSHBoss xdg-toplevel title, configuration acknowledgement and surface commit, and checked native listeners (branch run 46121989363). It used the package artifact built in run 46120074436, not a fresh build. The full Linux final-review package job also passed its fresh-build Weston smoke in branch run 46124619208. Chunk 9 names the two Linux surfaces this evidence comes from, because neither is a desktop. The Debian job launches the installed package under `weston --backend=headless-backend.so --use-pixman` with DISPLAY unset, which is a compositor with no shell, no panel, no file manager and no input method; tools/desktop_uri_smoke.sh drives an installed prefix's entry under `xvfb-run -a` with openbox after waiting for `xprop -root _NET_SUPPORTED`, which is an X11 window manager with no compositor at all. Both are entered by a script on a GitHub-hosted Ubuntu 24.04 runner, so the honest matrix is headless Weston for Wayland and Xvfb plus openbox for X11. GNOME, KDE, sway and Hyprland, a real X server on real hardware, a mixed XWayland session and fractional scaling were exercised nowhere, and no rendered pixel was ever read back: those stay device-only.

**Next:** A basic headless Weston launch is tested, but full desktop environments, user interaction, clipboard, drag-and-drop, DPI, XWayland interoperability and other compositors are not verified. Protocol logging does not validate rendered pixels.

**Acceptance criteria:**

- [ ] Exercise native GUI and terminal selection on full supported Wayland compositors and X11, including mixed XWayland sessions, scaling, rendering and native desktop interactions.

## locale.translations

**Area:** Localization/accessibility · **Status:** partial

English, Spanish, German and French catalogs are embedded for the native GUI and internal engine. Automated catalog, placeholder and GUI tests cover selected messages and locale behavior; they do not prove human translation quality or cover every dynamic diagnostic. Server/OS diagnostics and protocol data can remain untranslated. The standalone CLI is not shipped. Additional languages should be prioritized with community demand and human review; adding one requires registering it in Rust and assessing plural rules, RTL and input behavior.

**Next:** Only four catalogs ship. Other upstream languages are not supported; the current singular/other API cannot express every CLDR plural category. User-facing dynamic errors and real-device/assistive-technology behavior require further review.

**Acceptance criteria:**

- [ ] Choose additional languages based on user demand and maintained human review; register and test any new catalogs and expand plural/RTL support when needed.
- [ ] Validate supported GUI strings and accessibility in real platform workflows; do not imply untranslated protocol data or server diagnostics are localized.

## platform.make-linux

**Area:** Packaging/platforms · **Status:** partial

source/linux/Makefile wraps the native Tauri build and installs the GUI, desktop entry and icons under PREFIX (default /usr), optionally staged under DESTDIR. The Debian CI distribution suite runs the install recipe with an isolated stub binary and checks custom paths, default paths and permissions. A Linux CI run built via Make, staged under a custom prefix and opened the resulting GUI under Xvfb; the Debian workflow repeats this smoke. There is no CLI in this distribution. The desktop entry now names the runtime prefix, not DESTDIR or the session PATH; GIO launches a stub from a prefix with spaces and special characters. Linux CI also launched the real custom-prefix GUI via its desktop entry using GIO and an SFTP URL, with the prefix absent from PATH. An isolated XDG configuration selects the generated entry as the default SFTP handler; GIO discovers it and passes the URL to a stub without PATH lookup. The prefix install is now driven end to end by tools/desktop_uri_smoke.sh in the Debian job: the entry it installed has to name the prefix executable in Exec and TryExec rather than relying on PATH, take a URL argument, advertise the scheme and survive desktop-file-validate; update-desktop-database has to list it in the prefix's own mimeinfo.cache; xdg-mime has to make it the scheme's default and say so when asked; and a delivery by name and a delivery through that selection each have to end in a visible window whose /proc/<pid>/exe is the prefix's executable, which is what a name search alone cannot tell from a system-wide install. Every refusal names the fact it turned on. None of this has run in a workflow yet, and the regressions cited here drive the same script against stand-ins for update-desktop-database, xdg-mime, gio and xdotool.

**Next:** The supported Linux GUI build and staged launch are exercised. Menu discovery and scheme-handler selection from a custom prefix are asserted twice over - by tools/desktop_uri_smoke.sh, which the Debian job runs against the prefix it just installed, and by regressions that drive that smoke against stand-in desktop tools - and the first of those now runs in CI: run 47466723284, step 17, installs the custom prefix and runs the smoke against it, green. What a headless runner still cannot show is a desktop session - no compositor, file manager or user preference takes part in that selection. The former console client is not shipped. This row is Linux-only by nature, so the ledger's rule that a verified row cites every platform it ships on cannot be met here and it stays partial for that reason alone.

**Acceptance criteria:**

- [ ] Validate desktop menu discovery and scheme-handler selection from a custom-prefix install.
- [ ] Do not claim the retired console client is installed.

## platform.cmake-linux

**Area:** Packaging/platforms · **Status:** partial

CMake wraps the native Tauri build, registers Rust and UI CTest entries, and installs the GUI, desktop entry and icons using CMAKE_INSTALL_PREFIX and DESTDIR. A Linux CI run built with CMake and opened the staged GUI under Xvfb; the Debian workflow repeats this smoke. A distribution test also exercises a custom prefix containing spaces with a stub executable. The retired CLI and man page are not installed, and CMake does not explicitly reject non-Linux hosts. The desktop entry is generated at install time using the effective runtime prefix, including cmake --install --prefix, independent of DESTDIR or the session PATH. Linux CI also launched the real custom-prefix GUI via its desktop entry using GIO and an SFTP URL, with the prefix absent from PATH. An isolated XDG configuration selects the generated entry as the default SFTP handler; GIO discovers it and passes the URL to a stub without PATH lookup. The CTest entries CMake registers are executed by a Debian step: it configures the project (LANGUAGES NONE, so configuring needs only cargo, npm and python3) and runs `ctest --output-on-failure`, which is `cargo test --workspace --all-targets` and `npm --prefix ui test` - the same commands debian/rules and the check job already run, so the entry proves the registration a CMake user gets rather than adding coverage. The prefix install is then driven end to end by tools/desktop_uri_smoke.sh as described under platform.make-linux. Neither step has run in a workflow yet.

**Next:** The native Linux build and staged GUI launch are covered. A Debian step configures the CMake build and runs both registered CTest entries (rust-tests, ui-tests), and the custom-prefix install is discovered, selected and delivered through the desktop's own database by tools/desktop_uri_smoke.sh; both have run - run 47466723284, step 16 for the CTest entries and step 18 for the CMake prefix, green - and what has not happened is a real desktop session doing the selecting. The upstream console client is not shipped. This row is Linux-only by nature, so the ledger's rule that a verified row cites every platform it ships on cannot be met here and it stays partial for that reason alone.

**Acceptance criteria:**

- [ ] Exercise desktop menu discovery and scheme-handler selection for a custom-prefix install and run the registered CTest entries.
- [ ] Do not claim the retired CLI is installed.

## platform.debian-package

**Area:** Packaging/platforms · **Status:** partial

debian/rules and debian/control build a native GUI-only package with its desktop entry, icons and documentation. Linux CI builds the actual package, checks its contents, installs it and launches a window under Xvfb. A branch run passed these checks; an earlier run built and installed successfully but failed the GUI smoke without enough diagnostic output, so launch reliability is not established. The retired CLI and its man page are not packaged. CI also defines a synthetic same-payload older-version upgrade, removal and purge test; this is not a migration test from a historical release. Shell integration is per-user and is not removed by dpkg. The package job in branch run 46120074436 passed the synthetic upgrade, removal, purge and custom-prefix GIO/Xvfb smokes on Ubuntu 24.04. The separate general-check job failed on temporary workflow trigger policy; it is not evidence. The full final-review package job passed again in branch run 46124619208. The launch smoke now reports which of its causes happened instead of one sentence for all of them: it waits for the window manager to own the root window rather than sleeping a second, searches for a window belonging to the application's own pid, prints the exit status the application died with and the tail of its log, and on a timeout prints the process state, every window title on the display and available memory. Two drift cases pin those shapes and that both custom-prefix steps deliver through tools/desktop_uri_smoke.sh, so the diagnostics cannot quietly go back. The upgrade step is unchanged and still synthetic: the repository published its first release, `v2026-12-3`, on 2026-12-02, and it carries no `.deb` (an APK, `sshboss-gui` and `sshboss-gui.exe`); the job uploads no .deb artifact either, so there is still no historical package to migrate from, and the job runs on ubuntu-24.04 alone.

**Next:** A same-payload synthetic version upgrade and removal passed on Ubuntu 24.04. Migration from a historical release cannot be exercised from this repository at all: the only release is the first one, published on 2026-12-02, and it ships no `.deb`, so there is no older package to migrate from, and the job keeps no package artifact between runs. Real desktop menus and default selection are asserted headlessly by tools/desktop_uri_smoke.sh in the two custom-prefix steps, and other Debian environments are not built on - the job runs on ubuntu-24.04 alone. The intermittent GUI-launch smoke has a mechanism-level diagnosis rather than a run to point at: no run in the retained history failed that step, so the original failure could not be re-examined, and what the step discarded when it failed - the application's exit status, which process owned the window, what else was on the display - is what it now reports. The upstream CLI is deliberately omitted.

**Acceptance criteria:**

- [ ] Investigate the intermittent launch-smoke failure and exercise package upgrade/removal and desktop integration on supported Debian environments.
- [ ] Do not claim the retired console client is shipped.

## platform.prefix-lookup

**Area:** Packaging/platforms · **Status:** missing

Not applicable to this distribution: the GUI embeds its engine and never looks up PREFIX/bin/sshboss. The prefix behaviour that does ship is real and cited where it runs: Make and CMake honour PREFIX and DESTDIR, the generated desktop entry names the effective runtime prefix rather than the session PATH, and a GIO launch reaches it from a prefix with spaces and special characters absent from PATH (platform.make-linux, platform.cmake-linux).

**Next:** There is no separate core to find under a prefix, so this row has no behaviour to build and no case that could pass. This is an exclusion, not debt; the installer rows carry what ships.

**Acceptance criteria:**

- [ ] No restoration is planned for the GUI-only distribution.
- [ ] Keep the shipped prefix behaviour cited by platform.make-linux and platform.cmake-linux, whose gui-distribution cases run in the Debian job.

## platform.posix-runtime-services

**Area:** Packaging/platforms · **Status:** partial

Linux provides private filesystem and configuration helpers and signal handling. The native implementation differs from upstream POSIX runtime services and does not use the retired curl subprocess. Linux and Windows host tests exercise bounded SSH exec capture over a mock server, including interleaved stdout/stderr, a combined limit, timeout, and connection reuse; that is not a local child-process test. An isolated Linux subprocess checks SIGINT, SIGTERM and SIGWINCH delivery, flag clearing, inherited-ignore reset, and restored default termination, and asserts an empty report from each of the three calls: handler installation, restoration and the inherited-ignore reset no longer discard their results but return one sentence per disposition they could not change, which keepuptodate and the editor monitor report through their status channel before the first pass and on the way out, because a watch loop without interrupt handling looks exactly like one with it. That reporting is code no CI run has executed. The same file's terminal-mode handling stopped absorbing refusals too: a secret prompt whose echo cannot be suppressed says so on stderr before the prompt is written, because the alternative is a password typed onto the screen, into scrollback and into anything recording the session with nothing to say it happened, and it is a warning rather than a refusal to read, since failing closed would turn a visible prompt into a lockout with no way out of the same terminal; a shell whose terminal will not go raw reports what the cooked mode costs - Ctrl+C stopping this process instead of reaching the remote shell, arrow keys and tab completion sending escapes nobody interprets - and a terminal left in raw mode on the way out says to run `reset`. Neither refusal can be provoked on a runner whose stdin is a pipe, so what is asserted there is the wording of the echo warning and the silence when there is no terminal to take over. `ensure_default_sigint` still has no shipped caller and now records why: the distribution is a window plus its one-shot actions, the console client that would call it is out of scope as automation.command-interpreter says, and resetting SIGTERM to its default in a window means dying at once on session logout with no state saved, which is a window-lifecycle decision rather than a platform helper's. unit (UnitTest.cpp) is cited on all three platforms as a pointer, not as evidence: the C++ suite has no build target anywhere and every platform record flags it not runnable, so TestPlatformServices never ran. What did run is the Rust side - platform-linux and platform-signals in the Debian job's `cargo test -p sshboss-platform`, and proto-ssh's two bounded-exec cases in the Debian and Windows jobs - all of them process-level cases on a GitHub-hosted runner, with no desktop session and no compositor involved; Android's citation is the same host-side code the APK is built from. Local child stdout/stderr capture, Windows console control events and an Android device's own runtime stay device-only.

**Next:** Linux host tests cover isolated signal handling as well as filesystem/configuration, and Linux/Windows tests cover bounded mock-SSH exec output. Local child stdout/stderr capture, real SSH servers, Windows console control events, and Android runtime behavior remain unverified. The handler install itself runs in CI - `posix_watch_signal_handlers_are_isolated_and_restore_defaults` asserts that every handler is accepted - but the failure report cannot be provoked anywhere: nothing a runner can do makes `sigaction` or `SetConsoleCtrlHandler` refuse, so the sentences the code returns stay unread. The two terminal-mode warnings need a terminal that refuses a mode change, which no runner with a piped stdin can produce, and the Windows console half - whether the handler is granted or refused in a watch loop, and what the user is told either way - has never run on any runner. The local-shell surface this row used to ask for a test of is gone: `run_local_shell_command`, `stderr_is_terminal` and `launch_gui_application` had no caller in the product, no route, no menu entry and no case, and they were removed rather than tested - a GUI-only distribution never runs a local shell command, so there was no capture to verify.

**Acceptance criteria:**

- [ ] Keep local child-process capture out of the product: nothing in a GUI-only distribution runs a local shell command, and the unreachable helper that would have was removed rather than tested.
- [ ] Validate Windows console control events and relevant Android runtime behavior on real hosts and devices.

## platform.terminal-and-console

**Area:** Packaging/platforms · **Status:** partial

The shipped terminal is the embedded one. crates/sshboss-terminal holds the screen the page renders: a VT parser that completes an escape sequence split across two socket reads instead of printing it as text, scrollback that survives a read of all text, a selection that names the cells the window drew, and a title that follows the stream. The service's bridge recognizes the shell's prompt at every byte boundary, refuses control characters and cancels on Ctrl-C. The page's own surface is asserted in jsdom: a terminal the backend refuses is reported rather than left black, closing a terminal ends the shell it was showing, and Escape inside an active terminal reaches the PTY without closing the modal. Upstream's console entry point and its separate command-line client are not part of the GUI-only distribution, and no case is planned for either. Which terminal program `terminal` starts, and how that depends on the display server, is desktop.wayland-session. The shipped bundle's terminal is asserted in every job as well, with no shell behind it: ui/tests/TerminalRenderer.test.mjs paints synthetic frames through the real renderer (every cell and the cursor, a resize reported only when the grid really changed), encodes a key into the byte sequence the shell expects, reports the session's initial grid and later window resizes in order, polls frames and paints them, closes the remote shell when its window closes, falls back to the native Tauri clipboard when the WebView denies its own, and pauses frame polling when a mobile app is hidden without killing the shell; ui/tests/TerminalInput.test.mjs drives the input attachment - a typed character reaching the shell once and leaving the field empty, Enter as a carriage return rather than the newline a textarea produces, Backspace on an empty field deleting in the shell, and an input method held until its composition commits. The frames are synthetic, so a real shell's output reaching the rendered screen is still what chunk 9 has to produce. None of this ran inside a desktop session. The terminal crate and the service bridge run in the cargo steps, the gui cases run in jsdom, and the bundle's renderer and input cases paint synthetic frames - in the Debian, Windows and Android jobs alike, with no compositor involved anywhere. The chunk-9 window smokes (Xvfb plus openbox for a prefix install, headless Weston for the package) prove that a window appears and nothing more; neither opens a terminal, so neither is evidence for this row. A real PTY behind the rendered screen stays device-only, and this workspace has no channel into a packaged WebView that could read one. One terminal limitation is the product's own rather than a gap in evidence: a Mosh terminal needs direct UDP to the server, so the engine refuses it over an SSH jump tunnel or a TCP proxy and says to open a standard SSH terminal instead (crates/sshboss-engine/src/url_and_raw.rs), and the page states the same restriction where the site option lives.

**Next:** No case drives a real shell end to end. The terminal crate is the screen model, the bridge cases are the dispatch side, the page cases run in jsdom against a stubbed backend, and the bundle's renderer and input cases paint synthetic frames through the real renderer and encode real keys - so the screen, the key path and the polling are each covered on their own, and what is still missing is a PTY's own output arriving in the rendered screen. Android's citation is host-side - the terminal crate, the service bridge cases (`service-terminal`) and the bundle's suites all run in the Android job, on its Linux host - so it proves the code the APK carries behaves, not the device's own PTY. Mosh is the exception on the same screen: it needs direct UDP reachability, so it refuses SSH jump tunnels and TCP proxies rather than quietly falling back (`crates/sshboss-engine/src/url_and_raw.rs`), and the page states the limit before one is opened (`source/gui/web/index.html`).

**Acceptance criteria:**

- [ ] Open the embedded terminal against a real shell in a desktop session and show that what the shell wrote is what the screen renders, including a prompt the bridge recognizes (chunk 9).
- [ ] Repeat it on a physical Android device, where the PTY and the foreground service are the device's own (chunk 11).

## platform.linux-file-events

**Area:** Packaging/platforms · **Status:** partial

The synchronization watcher uses filesystem events and retains interval polling as a safety net when a watch cannot be installed. What ran, and where: the watcher cases run inside `cargo test -p sshboss-engine` on a GitHub-hosted Linux runner in the Debian job and in the host-side cargo steps of the Windows and Android jobs, with the image's default inotify limits. Nothing here draws a window, so no desktop or compositor is involved. Chunk 9 did not spend the watch budget - no runner's fs.inotify.max_user_watches was lowered - so the polling fallback is proven by the case that fails to install a watch on purpose, not by an exhausted host. A device's own file events through a DocumentsUI-granted folder, and a third-party server's Keep up to date, stay device-only.

**Next:** The watcher's own cases run in every platform's job, Android's included, but they run on a Linux host: they prove the code the APK carries wakes on a local change and falls back to timed polling when a watch cannot be installed, not that a device's file events reach it. Actual resource exhaustion - a host whose watch budget is spent - and real third-party server behaviour remain unverified, and the retired live-dav cases that described them need a `sshboss` binary this repo does not build.

**Acceptance criteria:**

- [ ] Spend the native watch budget on a real host (a lowered inotify limit) and show the polling fallback still carries the synchronization.
- [ ] Run Keep up to date against a third-party server rather than the fixtures (chunk 10).
- [ ] Observe file events through a DocumentsUI-granted folder on a physical Android device (chunk 11).

## platform.conversion-completeness

**Area:** Packaging/platforms · **Status:** partial

SSHBoss ships Linux, Windows and Android hosts. The legacy Linux conversion guard checks selected repository text and Linux packaging for retired constructs and installer-list drift; platform-specific host code and fixtures are intentionally excluded. It reports selected text that cannot be read as UTF-8 rather than silently passing an incomplete scan. It runs in 'make -C source/linux check', as the CTest case 'platform-conversion-check', and in Linux CI. This repository-state check does not certify Windows or Android runtime behavior or conversion of every file.

**Next:** The guard reads repository text and Linux packaging, so it runs where that text is checked out: Linux and, since the Windows harness step, Windows. The Android job runs only the modules that assert Android behaviour, and a repository-state guard on a Linux host is not evidence about the Android target, so this row cannot collect Android evidence and stays partial for that structural reason rather than for want of a test. What no run covers is the guard's own scope: it checks selected repository text and Linux packaging for retired constructs and installer-list drift, and platform-specific host code and fixtures are excluded by design, so it is not whole-repository certification.

**Acceptance criteria:**

- [ ] Keep the guard running in the Linux and Windows harness steps, and name in the row which directories and file kinds it deliberately excludes, so a clean run is not read as whole-repository certification.
- [ ] Record that the Android target has no conversion surface of its own, so this row is verified on the two platforms where the repository text is checked out and stays partial only because the ledger's verified rule asks for a third citation that would be meaningless.

## platform.android-saf-editing

**Area:** Packaging/platforms · **Status:** partial

Opening, saving and reading properties in a granted Android folder go through LocalFs to the SAF bridge instead of the refusal: the editor reads the document bytes, saves create-or-replace the document, and properties rows carry the bridge's stat, on the main pane and on a granted other pane alike. The stale-save guard compares at the bridge's seconds precision, the same granularity remote saves use. A save whose stat fails proceeds to the bridge write, because a missing document and an unreadable one are indistinguishable there and the write creates what is missing; a genuinely broken write still surfaces its own error. The page offers the editor for granted folders again; chmod and other unsupported operations retain named refusals (see platform.android-saf-refusals); transfers, copy/move and polling are tracked separately. Android whole-document and chunked reads resolve documents inside the I/O error handler, so provider resolution errors are reported through the bridge rather than escaping the worker setup. A packaged Android emulator test obtains a real shared-storage folder grant through DocumentsUI, lists and reads an existing file, refuses a stale editor save, edits and creates files, checks file properties and the edited bytes outside the app, and reopens the granted folder after a process restart. Structured SAF editor URIs must name an immediate child of the active pane; host tests cover both panes and the emulator tests a sibling read/write refusal. The Android bridge resolves document IDs against each parent listing rather than querying arbitrary descendant IDs directly, and retains structured parent paths across staged writes. A packaged emulator checks that a direct child ID works and a flattened descendant ID is refused, as well as nested files named document. This relies on the provider reporting truthful child listings. The packaged API 35 x86_64 Android emulator scenarios were rerun successfully with later code in branch run 46124619130; coverage is limited to the specific scripted provider and operations. Host fixtures now model a provider that is not shared storage - opaque document ids unrelated to names, two grants, a grant withdrawn mid-operation, a document that is listed and then refused when it is opened, a size that disagrees with the bytes it hands over, two children sharing one display name and a concurrent creator that takes the requested name - so the paths only such a provider reaches are exercised on the Linux and Windows hosts and in the Android job. The fixture is a model of the contract the Kotlin adapter documents, not a third-party provider. A create reports the name that was asked for, because the adapter returns the application's own parent-relative URI rather than the provider's flattened document id: a save whose name another writer took between the lookup and the create is stored under a name nobody asked for while the caller is told it succeeded, and on the streamed path every chunk append resolves that name afresh, so the bytes go into the other writer's document and the one created for this publication stays empty. Two children may share one display name, and then the name addresses only the first of them while the second is reachable by nothing a listing reports. Metadata the provider does not report stays absent - no size, an mtime of 0, no permissions, owner, group or date - instead of being invented for a properties row.

**Next:** The emulator exercises the Android external-storage DocumentsProvider for a single granted folder, including stale-save refusal, grant persistence and the descendant-ID refusal. Opaque ids, duplicate display names, a contested create, a withdrawn grant and absent metadata are exercised against a host fixture that models the adapter's documented provider contract rather than against a third-party provider, so no provider's own behavior is confirmed. Directory properties, large documents and physical-device behavior remain unverified.

**Acceptance criteria:**

- [ ] Validate provider-aware containment and properties against real third-party DocumentsProviders and physical Android devices, including revoked permissions, duplicate display names and large documents, and compare what each provider reports with what the host fixture models.

## platform.android-saf-local-copy-move

**Area:** Packaging/platforms · **Status:** partial

Copies stage or stream through LocalFs with existing conflict policies and explicit granted-destination publication-risk consent; provider publication is not atomic and can overwrite concurrent changes or leave partial documents. All transfer moves involving a granted source or destination now refuse at API and worker boundaries, regardless of consent. No provider implements atomic immutable-version conditional deletion. Explicit manual delete and same-pane rename are unchanged. Historical emulator move successes used copy-then-delete and do not validate the restricted routes.

**Next:** The move refusal and retention regressions run in the service suite on the Linux and Windows hosts; the updated Android emulator scenarios have not run, because the workspace suite that precedes the emulator smoke is red - and at `add6ce9` it is red for a named reason: `test_a_commit_that_races_the_pause_is_not_reported_as_a_pause` failed on run 47480044404 because the restore watcher read its key baseline inside the first stopped look, so a commit landing in the lookup that stops the app was reported as a window that never opened. The baseline is read before the first lookup now, a genuinely dirty directory is `WATCHER_STALE`, and the cases drive the watcher by lookup count rather than by 0.1 s timers, so the step should pass; no run has yet carried these scenarios past it. Two granted trees, third-party DocumentsProvider implementations, concurrent replacement and physical-device safety acceptance remain blocked; no provider-safe move capability is enabled.

**Acceptance criteria:**

- [ ] Extend the existing emulator transfer and cap-refusal coverage to other document providers and physical devices, and check on a device what the host fixture models: that a failed copy leaves the destination's bytes, that a withdrawn grant is reported as a loss, and that a refusal names the document rather than its id.

## platform.android-saf-session-transfers

**Area:** Packaging/platforms · **Status:** partial

Copies stage or stream through LocalFs with existing conflict policies and explicit granted-destination publication-risk consent; an existing destination document is retained as one pending conflict operation that publishes nothing until it is answered, and the emulator smoke cancels it and re-reads the provider document to prove it survived (run 47524417661 failed that case while it still expected a 409); provider publication is not atomic and can overwrite concurrent changes or leave partial documents. All transfer moves involving a granted source or destination now refuse at API and worker boundaries, regardless of consent. No provider implements atomic immutable-version conditional deletion. Explicit manual delete and same-pane rename are unchanged. Historical emulator move successes used copy-then-delete and do not validate the restricted routes.

**Next:** The move refusal and retention regressions run in the service suite on the Linux and Windows hosts; the updated Android emulator scenarios have not run, because the workspace suite that precedes the emulator smoke is red - and at `add6ce9` it is red for a named reason: `test_a_commit_that_races_the_pause_is_not_reported_as_a_pause` failed on run 47480044404 because the restore watcher read its key baseline inside the first stopped look, so a commit landing in the lookup that stops the app was reported as a window that never opened. The baseline is read before the first lookup now, a genuinely dirty directory is `WATCHER_STALE`, and the cases drive the watcher by lookup count rather than by 0.1 s timers, so the step should pass; no run has yet carried these scenarios past it. Two granted trees, third-party DocumentsProvider implementations, concurrent replacement and physical-device safety acceptance remain blocked; no provider-safe move capability is enabled.

**Acceptance criteria:**

- [ ] Extend the existing emulator transfer and cap-refusal coverage to other document providers, large-document memory pressure, concurrent writers and physical devices; keep granted-folder resume refused until safely supported, and keep publication documented as not atomic because a provider truncates a document when it opens it for writing.

## editing.non-utf8-encodings

**Area:** Editing/search · **Status:** partial

CLI and browser editor support explicit legacy encodings with strict decoding and encoding, line-ending and BOM controls. When opening undecodable text the browser offers an encoding retry; content search accepts an encoding and skips binary or undecodable files. Remote editor and search downloads are bounded by streamed bytes, not just server-reported sizes.

**Next:** Linux loopback WebDAV and a packaged Android emulator cover Windows-1252 editing and content search; Linux additionally exercises UTF-16LE with a BOM; GUI encoding retry is exercised with a stub service. Binary detection is heuristic, remote editor mtime checks are not atomic, and production servers and physical devices remain unverified.

**Acceptance criteria:**

- [ ] Exercise additional encodings and negative cases against other servers, Android providers and physical devices.
- [ ] Retain strict refusal of unrepresentable output and document binary detection limits.

## automation.upstream-xml-compatibility

**Area:** Automation · **Status:** missing

Rows that describe an unimplemented capability carry no implementation files; the log itself, its schema and its validation cases belong to automation.xml-action-log, and the lineage is acknowledged in NOTICE.

**Next:** Consumers of the inherited action-log format cannot read these logs, and that is a decision rather than an unfinished port: the log carries SSHBoss's own `urn:sshboss:session:1.0` namespace, so a reader that selects the inherited namespace finds no elements at all. The element shape, the grouping rule and the schema-validation cases survive - `automation.xml-action-log` holds them - but nothing here promises that a program built for the other namespace can parse the output, and no case claims it. Reading a foreign log was never implemented either: there is no importer to test. If that compatibility is wanted later it needs a reader that accepts a foreign namespace and a producer switch, which is a design, not a missing test.

**Acceptance criteria:**

- [ ] No restoration is planned. The log names this program, and the acknowledgement in NOTICE records the lineage.
- [ ] If reading foreign action logs is ever wanted, it needs an importer that accepts a foreign namespace, with a case per accepted shape and a refusal for anything else.

## gui.local-symlink

**Area:** GUI · **Status:** partial

Symbolic links can be created in a local pane, not just over SFTP: the other pane of a local tab goes through a new local branch in link_remote_async, the main pane through a new /api/local/link endpoint, and both share one helper (create_local_link) that validates two different single-leaf names, refuses a taken link name, and calls gui_os.create_local_symlink after resolve_contained. The page dialog is one pane-aware promptLink(side), offered from the Local menu for the local pane and the Commands menu for the remote pane with no new translatable strings; a granted folder is refused by the shared app-storage message in both layers. On Windows the shared helper chooses symlink_dir or symlink_file by what the target is and returns the requirement behind a refusal (crates/sshboss-platform/src/gui_os.rs): ERROR_PRIVILEGE_NOT_HELD becomes a sentence naming SeCreateSymbolicLinkPrivilege, the local security policy, Developer Mode and running as an administrator, with the operating system's own error kept at the end, while every other refusal stays the filesystem error it is, so a taken link name still reads as one. The service still turns that into a string for the page, so the wording a user sees for a missing privilege is now the client's rather than Windows'. The one Windows case that creates a symlink (directory_sync_refuses_directory_symlinks_when_supported) tolerates os error 1314 because the link is only a fixture for the directory sync it asserts, so its passing has never said whether the runner could create one; the probe step in windows-build.yml now reports that as an annotation on either outcome, without failing the job and without claiming anything about create_local_symlink.

**Next:** Link creation itself is proven only on Unix: the creation test is cfg(unix) because Windows needs a symlink privilege (or developer mode) this suite cannot grant itself, and Android runs no Rust tests. Validation and the granted-folder refusal run on every platform. The Windows half is now observed on a runner rather than settled: the probe step in the Windows job ran at `add6ce9` (run 47480044437) and its annotation says that runner created a directory symbolic link in a plain directory and read it back - so link creation on a GitHub Windows runner is a fact, while a runner without the privilege and a user's own machine are not. The product's own path now explains the privilege requirement, and two cases pin that mapping on the hosts that run - they construct the Windows error code rather than provoke it, because the suite cannot grant itself the privilege and Linux has no error 1314 to produce - but neither half has been seen on Windows itself: no run has shown link creation there, and none has shown the explanation a refused runner would produce.

**Acceptance criteria:**

- [ ] A Windows CI run proving link creation in a plain directory, and showing the backend's privilege explanation on a runner that cannot create one - the explanation is code now, unrun.
- [ ] A device or emulator run proving link creation in Android app storage.

## gui.remote-delete

**Area:** GUI · **Status:** partial

Remote deletes walk the selected tree, unlink symlinks without following them, reject unsafe server-provided child names, and report errors per selected name. A missing top-level entry is treated as already deleted. Partial failures are included in the service response and shown in the GUI error log; a failed child operation never counts the whole tree as deleted. A selected directory now goes through `/api/remote/delete` with `recursive: true`, which enqueues a `RemoteTreeDelete` row instead of holding the walk inside the request: the row reports how many entries this pass deleted, a failure says where it stopped and that the rest was not attempted, and retrying continues from what is left. The page asks for the queued form only when the selection contains a directory; a file list still answers in one reply.

**Next:** Recursive remote deletion is not transactional and can leave a partially deleted tree; that warning stays. The queued path's case passed in the master runs at `5aadf51` - every job runs the service suite, which includes it - so a stopped delete, its retry and the count starting over are proven on all three platforms. What remains is one real server per protocol family dropping the connection mid-delete, and the non-transactional warning that no amount of retrying removes.

**Acceptance criteria:**

- [ ] Drop the connection during a queued tree delete on one real server per protocol family and retry it to completion.
- [ ] Exercise interruption against other production-like servers and physical devices; retain the non-transactional warning.

## gui.server-monitor

**Area:** GUI · **Status:** partial

Upstream has no counterpart: this is the SSHBoss-only multi-server monitor, specified in docs/server-monitor.md and compared there against SinaXhpm/Submarine. One shared TypeScript display (ui/src/components/monitor.ts) is opened by the Monitor toolbar button in the native window and in the Android app, and both hosts call the same four service routes: GET /api/monitor/hosts, POST /api/monitor/sample, and GET/POST /api/monitor/settings. The service builds one fixed read-only Linux probe in crates/sshboss-service/src/monitor.rs, runs it over the tab's already authenticated SSH connection, and persists the settings document as monitor.json in the configuration directory, which the full-backup bundle carries. What the cited cases actually drive: ui-server-monitor runs the shared component in jsdom against a stubbed transport - a selection that opens normal tabs and polls one host at a time while keeping remote names as text, saved sites going through the injected host-key-aware connection callback, a failed host keeping its last good values visibly stale without hiding healthy hosts, pause and resume during an in-flight sample, detail and compact GPU views and keyboard navigation sharing one selection, closing that stops future polling but preserves the selection, explicit network formatters and outage duration, persisted settings with outage notices and beeps, per-server pause and custom metric configuration applied and persisted, a picker that clears stale saved sites while reloading and after a failed refresh, and visual scales that are explicit about unknown sensors and unknown link maxima. gui drives the same display through the real page: opening the shared component, sampling the selected session, rendering telemetry, loading persisted settings and network rates, reusing the terminal endpoint for the monitor shell, resuming monitoring when that shell closes or fails, and keeping the session tab when the monitor closes. service proves the routes refuse an empty, duplicate, non-numeric or oversized tab selection and an out-of-range timeout, report disconnected and unsupported instead of inventing a sample, validate and round-trip the settings document, log the outage, refuse an outage threshold of zero, and never put a saved site's username or password in a response; the container case proves the persisted monitor document and its custom commands are encrypted and locked with the vault. backup carries monitor.json through the distribution-compatible export. None of this is a desktop claim: the component cases run in jsdom and the route cases run against a service instance in a temporary directory, in the Debian, Windows and Android jobs alike. A `df` line the parser cannot read is dropped rather than shown as a filesystem with no capacity or no use, and the reason is written at the expression that decides it: the host's output is text, and a wrong number in a disk list is worse than a row the list does not have.

**Next:** Every polled host in these cases is a fixture. No case has read a real server's /proc/stat, /proc/meminfo, /proc/net/dev, lscpu, df -Pk, nvidia-smi, amd-smi or rocm-smi output through an authenticated SSH exec channel, so the parsers in crates/sshboss-service/src/monitor.rs - CPU deltas and topology, NVIDIA's old and new driver fields, AMD records joined by ID, ROCm bytes, wrapped df lines, nonced custom blocks, the outage threshold - are unit-tested against recorded text rather than a machine's own readings, and the bounded exec deadline and its 2 MiB cap are proven over the loopback SSH fixture in sshboss-proto, not against a server. GPU telemetry on a host that actually has a GPU, the outage notice and beep on a real desktop session, and the custom-metric approval question as a person meets it are unverified. Android's citation is host-side: ui-server-monitor and gui run in the Android job's npm test, and the service routes do not run there at all, so nothing here proves the device's own monitor.

**Acceptance criteria:**

- [ ] Sample one real SSH server through the monitor's own routes and show that the readings the display renders are the readings that server's /proc and vendor tools report, on a host with a GPU and its vendor CLI present and on one without either.
- [ ] Stop a real server so a saved-site poll crosses the outage threshold, and show the notice, the beep and the recovery on a running desktop session rather than in jsdom.

## backup.full-export-import

**Area:** Sessions/configuration · **Status:** partial

Full exports refuse external SSH/TLS material, CA directories and file-based public-key pins; use supported key/session export or migrate material first. Key/session merges refuse conflicting shared presets and host keys, but are not a crash-transactional multi-file restore. Linux and Windows backup and interchange regression checks passed at b46fdca (GitHub Actions run 46104449707); see docs/backup-portability.md for limitations. Encrypted portable full application backup (`SSHBBAK1`, independent password, Argon2id + AES-256-GCM, LF-normalized, CRLF-tolerant, no absolute config_dir) and transactional undo-journaled restore (`restore_journal.rs` + `ConfigDirectoryLock` + Linux/Android/Windows directory sync barriers). Covers sessions.ini, vault SSH keys + metadata rewrapped under the destination's unlocked vault key, workspaces.json, bookmarks.json, preferences.json, accounts.ini, sshhostkeys, explorer-commands.json, custom-commands.json, monitor.json, and transfer-presets.ini, and clears device-local auto-reconnect.json. `backup_is_distribution_compatible_between_linux_windows_and_android` tests simulated Linux→Windows→Android format round-trip on CI hosts with vault SSH key rewrapping, encrypted stores, fail-closed validation, and CRLF file tolerance. Implemented in crates/sshboss-engine/src/{backup.rs,restore_journal.rs}, `backup export|import <file>` in script.rs, and `POST /api/backup/{export,import}` in crates/sshboss-service/src/lib.rs. A packaged Android debug APK emulator test exports an encrypted backup, checks refusal of unconfirmed, wrong-password and corrupted imports and active-session restore, then restores over a changed site list. It verifies the existing Keystore-wrapped key stays unchanged, no restore journal remains, and restored credentials reconnect after process restart. A second emulator test exports from one vault, clears the disposable app data, creates a fresh vault with a different password, imports the backup without replacing its destination key, and reconnects with restored credentials before and after process restart. The cross-vault Android test also restores an encrypted SSH-key fixture and its saved-site reference and label. Import deduplication decrypts the destination key and compares the original fixture both before and after restart; the destination ciphertext differs from the source. A disposable Ed25519 key authorized by a Paramiko SFTP fixture authenticates and lists the server after restoration into the fresh vault and again after an app restart; the test does not involve a physical device or a different operating system. A damaged-journal Android emulator test verifies the startup recovery gate rejects session access and unlock, preserves the journal, saved sites and vault key byte-for-byte, and allows reconnection after the test removes the damaged fixture. The packaged API 35 x86_64 Android emulator scenarios were rerun successfully with later code in branch run 46124619130; coverage is limited to the specific scripted provider and operations. The supported key/session export this row's refusals point at is the shared dialog in source/gui/web/key-session.js, and ui-key-session is its evidence: the packaged page embeds that script byte for byte rather than a stale copy, and a controller instance keeps its import scan state private while exposing only the dialog's actions. Those are build and privacy assertions about the dialog, not a cross-device restore. The key/session interchange carries the same limitation as an import from a client's own configuration: the vault is optional storage for a key *pair*, and a pair the interchange record carries only one half of stays half-complete when the other half cannot be read - an encrypted private key needs a passphrase nobody in the engine has, and a format this build cannot parse has no public line to give. The sidecar files holding a stored key's public half and label can refuse to write on their own too, on a full or read-only configuration directory, after the private half is stored and the import has already answered. Both were absorbed into silence; both are recorded with their reason now and reported once as an error-level log line, and neither fails the interchange, because the half that is stored is the half authentication needs.

**Next:** Android emulator coverage includes same-install restore, saved-site and SSH-key-fixture recovery into a fresh vault, and fail-closed handling of a damaged recovery journal. SSH authentication with the restored key is exercised against a disposable fixture on the same emulator, not across physical devices or operating systems. Recovery of an interrupted transaction is exercised too: the harness force-stops the application mid-import and restarts it, and the cited case then meets a pending journal with configuration gated, a wrong password refused, and the original site set restored without the transaction's own site. At fe75acd that ran for the selective transaction and not for the full one, whose interruption the watcher missed, so the full transaction's recovery rests on run 46373659761 - the same watcher, fixture and journal byte for byte, in a green job whose only harness difference is a log annotation - rather than on a current master run. Cross-device and cross-OS portability and physical-device behavior remain unverified; Rust backup format tests run on CI hosts. The key-metadata report is pinned by `a_public_key_that_cannot_be_read_is_recorded_with_its_reason_and_drained`, which runs in every job and bounds the named examples while counting the rest - the paragraph here used to say it had run nowhere, because no key named that module. What no case can make is a configuration directory refusing a sidecar write, or an engine being handed an encrypted key it is entitled to read. Both decisions this raised are taken rather than left open. No passphrase prompt: the vault is optional storage for a pair the user supplies, completing the pair from an encrypted private half is a convenience rather than the point, and a prompt would ask for a secret in order to fill in metadata. No new field on the interchange reply either - it is counts only today, and a field the page does not render would be invisible - so the log the page already polls is the channel. The interruption watcher this harness depends on had a hole of its own, and the merge's own Android run found it: run 47480044404 failed with `WATCHER_NOTHING` for a directory holding one published key, because the watcher read its "keys were already here" baseline from inside the first stopped look - so a commit that landed in the lookup the watcher uses to stop the app was recorded as state the caller had left behind. The baseline is now read once, before the first lookup, and a directory that really did arrive dirty is reported as `WATCHER_STALE` rather than as a window that never opened. The cases that drove the watcher with 0.1 s-0.2 s timers now drive it by lookup count, so which lookup publishes the key and which removes the journal is the test's decision rather than the runner's speed.

**Acceptance criteria:**

- [ ] Test backup portability across real Linux, Windows and Android devices, including authentication with restored SSH keys on each destination.
- [ ] Recover an interrupted full-restore transaction in a green run of the Android job, and exercise interrupted-restore recovery and the rest of this row on a physical device.

## desktop.remote

**Area:** Desktop integration · **Status:** partial

RDP/VNC/SPICE can use direct viewers or an on-demand loopback SSH port forwarder; requested tunnels fail closed if no usable forward exists, and downloadable tickets cannot establish a tunnel. A separate SPICE TLS port is not supported through the single-port forward. RDP saved passwords are not passed in process arguments; viewers must prompt or use their own credential facilities. X11/Waypipe binary and argv must match. The built-in X2Go KDrive viewer remains experimental. On Ubuntu 24.04 a disposable real KDrive server over loopback SSH exercised main-frame parsing, keyboard input in an X11 client, suspension, resume and termination in run 46139232341; the browser rendering path was not covered. Android external URI validation rejects unsupported or unsafe targets. Focused ticket, launcher and fail-closed tests passed on Linux and Windows in branch run 46120074371. The viewer is also asserted without a server, in every job: ui/tests drives the shipped bundle (ui/dist/sshboss-core.mjs) and requires a keyframe after a gap or a size-changing delta while ignoring stale frames, rejects malformed or excessive frames before the canvas is touched, encodes key, button, motion, update, geometry and control events with invalid input rejected rather than silently truncated, fails closed on unknown frame references, malformed regions, unsupported windows and images that are malformed, oversized, mismatched or concurrent, bounds the aggregate decoded image size before allocating any, keeps physical X keycodes with a server barrier at modifier release and paired modifiers alive until the last side lets go, writes input batches in order behind a barrier acknowledgement and fails closed on timeout and overflow, accepts only bounded known control messages, and runs the session end to end: a main image enables captured input and paints, bad or missed frames fail closed and notify once, too many pending messages close the session instead of dropping a delta, and malformed IPC closes it. Those frames and that IPC are synthetic, so this is the viewer refusing what it should and painting what it is given - not a server. TestDesktopSessionDetection is cited from the retired C++ suite, which has no build target and runs nowhere (see the suite registry): it is a pointer to what desktop session detection used to assert, not evidence.

**Next:** The viewer's own rendering, wire encoding, input and lifecycle are asserted against synthetic frames and synthetic IPC by the bundle's suites in every job, and native viewer launching by the GUI and service cases; what none of them covers is a real server. The Ubuntu loopback KDrive fixture tests a narrow real-server lifecycle and keyboard path, not browser rendering or other server versions and client platforms. RDP, VNC, SPICE and X11/Waypipe interoperability, credential handling and lifecycle behavior remain unverified on target desktops. Android emulator coverage is limited to specific unsafe native URI refusals. The desktop help no longer advertises an unimplemented embedded RDP fallback; gateway responses are hints rather than a bundled viewer.

**Acceptance criteria:**

- [ ] Test RDP launches against a disposable server, including viewer resolution, TLS/NLA options, jump-host relay and credential handling.
- [ ] Test VNC and SPICE viewer launches against disposable servers, including TLS options and generated viewer tickets where supported.
- [ ] Validate and complete the existing experimental X2Go KDrive viewer against real servers on intended platforms, including rendering, input, SSH forwarding and lifecycle; test X11/Waypipe and jump-host policy separately.
- [ ] Independently review any credential-bearing gateway actually shipped; keep XDMCP risk explicit.

## platform.android-saf-synchronization

**Area:** Packaging/platforms · **Status:** partial

Synchronization with a granted local side plans and applies through LocalFs: the planner walks the tree through the bridge, checksum criteria stat each document fresh and refuse an over-cap file naming it before its bytes are read, downloads land in a private stage and publish across the bridge replacing like the plain path, and uploads stage the granted source and run the guarded upload unchanged from the stage. Granted-side deletions stay lenient; keep-up-to-date cannot watch a content:// tree, so it polls it on the interval instead. The page offers both dialogues for granted folders. A packaged Android emulator exercises a real DocumentsUI grant with WebDAV: preview, upload, download, checksum comparison, local obsolete-file deletion and nested synchronization in both directions. A two-pass keep-up-to-date run uploads a file created after the first pass started, exercising interval polling with the external-storage provider. A checksum preview against WebDAV refuses a real provider file one byte over the cap and preserves both files. A separate long-interval polling task is cancelled after its first upload; cancellation finishes promptly and a subsequently created file remains local. The packaged API 35 x86_64 Android emulator scenarios were rerun successfully with later code in branch run 46124619130; coverage is limited to the specific scripted provider and operations. Host fixtures now model a provider that is not shared storage - opaque document ids unrelated to names, two grants, a grant withdrawn mid-operation, a document that is listed and then refused when it is opened, a size that disagrees with the bytes it hands over, two children sharing one display name and a concurrent creator that takes the requested name - so the paths only such a provider reaches are exercised on the Linux and Windows hosts and in the Android job. The fixture is a model of the contract the Kotlin adapter documents, not a third-party provider. A withdrawn grant fails closed on every call instead of answering with an empty listing or a zero size, either of which would read to a mirror run as a folder the user cleared out and make it delete the other side to match; the grant also leaves the roots the app offers, and a preview over it refuses naming the loss and plans nothing. An unreported timestamp is not the epoch: the bidirectional planner applies the time criterion only when both sides report one, so an undated granted folder is not downloaded over and an undated host is not re-uploaded to on every run that has no baseline to settle against. What that costs is pinned as well - a change nobody can date is invisible to a time-only bidirectional plan even when the sizes plainly differ, and the size or checksum criterion is what sees it, reported as a conflict when there is no previous synchronization to attribute it to either side.

**Next:** The emulator exercises nested synchronization, repeated polling, cancellation and checksum preview over-cap refusal with the external-storage DocumentsProvider and a WebDAV fixture. The withdrawn grant, the undated-peer decision and the naming of a cap refusal on an opaque-id provider are covered by host fixtures - a model of that provider contract and the planner's own cases - rather than by another provider on a device, so timestamp fidelity has a rule and a host case but no provider checked against it. Other over-cap paths, other providers, physical devices and concurrent provider changes remain unverified.

**Acceptance criteria:**

- [ ] Extend the existing nested-sync, polling, cancellation and checksum cap tests to other providers, physical devices and other over-cap paths, and check on a device what the host fixtures model: that a withdrawn grant is reported as a loss and never as an empty folder, and what each provider reports for LAST_MODIFIED against the planner's undated-peer rule.

## platform.android-share

**Area:** Packaging/platforms · **Status:** partial

SSHBoss-specific: upstream has no share sheet, so this row is about what the Android hand-off does and does not promise. Incoming: the adapter stages only ACTION_SEND and ACTION_SEND_MULTIPLE clipData items and EXTRA_STREAM URIs, refuses anything that is not a content URI, caps one share at 100 items and 512 MiB, gives each document its own UUID-named private batch under cacheDir/incoming-shares, names the file inside it from the provider's display name with every character outside [A-Za-z0-9._ -] replaced, cut to 100 characters and defaulted to 'shared-file', makes that file owner-only, counts the whole share against one 512 MiB budget, and deletes every batch it created if any part of the call fails. A sweep at the start of the next share removes batches older than three days that no pending record names, which is what a share staged but never acknowledged leaves behind - not what a failed one does. Staging runs on a background thread and is best-effort: a failure logs and toasts 'Cannot import shared files', so the Rust side never learns of it. The shell intercepts GET /api/shell/pending, publishes each staged path into a manifest with ops::record_android_share_manifest and acknowledges that path only after its publication succeeded (publish_pending_shares), so a blocked publication answers 500 and the next poll retries the same paths instead of forgetting them. Outgoing: sshboss_share_files takes 1 to 32 leaf names, validates each with ops::validate_leaf_name, refuses duplicates and an unusable side, prepares a private batch, fills it from app storage or from the selected remote tab, then hands the batch's FileProvider URIs to Intent.createChooser - ACTION_SEND for one file, ACTION_SEND_MULTIPLE for several - and discards the batch only when a step failed. The adapter checks again what the Rust side checked (1 to 32 distinct leaf names, none empty, '.', '..', or holding a slash, a backslash, a colon or a control character) and refuses a batch path that is not one of its own active batches inside the export root, so a batch the WebView names is not thereby a batch it can reach. A batch is kept after the chooser returns because a receiver reads asynchronously, and inactive batches older than the export lifetime are removed opportunistically. That lifecycle is share_export::ExportBatch, which every host compiles: the batch is discarded on drop unless open succeeded, so a cancelled or refused stage - a remote download the user stopped halfway - leaves no private cache behind that nobody was offered, and open answers that the chooser opened rather than that anything was received. A remote share is bounded twice: stage_remote_share refuses a declared total over share_export::MAX_EXPORT_BYTES before it starts and writes through LimitedWriter, which enforces the same cap on the bytes actually written because server metadata is not a trustworthy limit. The page asks for consent before staging, keeps the selected tab and directory, refuses directories before invoking the host, and reports a provider refusal.

**Next:** Nothing reports that a share was received, because nothing can: open_export returns when the chooser opened and the receiver reads the batch's content URIs afterwards at its own pace, so a share is a grant rather than a delivery. The page now says exactly that - the chooser is open, the app you pick reads the copies it was granted and may keep them - and a refusal before any chooser stays silent about one, both pinned by name. What is left is what no host test can show: an ACTION_SEND_MULTIPLE a receiver abandons after two files leaves the rest in the export directory until the opportunistic cleanup, and no fixture models the FileProvider itself, so what a real provider does with the grants it was handed is untested. A multiple-document share and the share-sheet resolver are still never exercised, because 'am start' has no URI-array extra and no way to attach ClipData. An incoming staging failure is invisible to Rust by design - the adapter logs and toasts, and its own batches are rolled back - so a share that never lands is reported only on the Android log.

**Acceptance criteria:**

- [ ] Drive one ACTION_SEND_MULTIPLE share through a named verify case; a fixture could share two staged files and select SSHBoss in the resolver the way tools/android_select_saf_folder.py drives DocumentsUI.
- [ ] Show on a device that a receiver which reads only part of an ACTION_SEND_MULTIPLE batch leaves the rest in the export directory until the opportunistic cleanup.

## Cross-cutting release gate

Preserve Linux Makefile/CMake and packaging workflows, add positive and negative tests, report dependency skips, and update the ledger and generated reports. `python3 tools/check_upstream_parity.py --require-full` fails while any tracked gap remains. The normal checker validates consistency, not behavioral parity.
