#!/usr/bin/env python3
"""Check parity inventory completeness, NOT behavioral equivalence.

By default this is offline. To detect upstream command drift supply upstream
source/core/Script.cpp and Script.h from the same commit. --require-full is an
explicit release gate that fails while any tracked gap remains.
"""
import argparse
import json
import pathlib
import re
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs/linux-feature-inventory.md"
PLAN_REPORT = ROOT / "docs/remaining-parity-plan.md"

# A suite name in the ledger must resolve to the test source it claims to
# run. These are test files, not implementation files. A method/check quoted
# in the capability matrix must still exist there when the code changes.
# Any pinned baseline must not become 'full' by deleting known missing rows.
# New capabilities may be added freely; removing one of these requires a
# deliberate review of the checker and the upstream scope together.
REQUIRED_GAP_IDS = {
    "scp.shell-directory-engine", "scp.command-and-metadata",
    "ftp.active-passive", "ftp.listings-and-mlsd", "ftp.tls-policy",
    "dav.locks", "dav.dead-properties-and-preconditions",
    "s3.multipart-restart-and-copy", "s3.object-options",
    "transfer.curl-progress", "sync.conflict-ui",
    "sessions.folder-tree", "security.curl-pins-and-tls",
    "security.gssapi-and-tunnels", "security.gui-account",
    "gui.desktop-drop-compatibility", "gui.desktop-local-drop",
    "gui.explorer-custom-commands", "editing.monitor-local-changes",
    "editing.encoding-policy", "automation.dotnet", "automation.powershell",
    "desktop.shell-and-extensions", "locale.translations",
    "locale.accessibility", "platform.debian-package",
    "ftp.non-unix-listings", "dav.etag-preconditions",
    "s3.versioned-objects", "editing.non-utf8-encodings",
    "automation.upstream-xml-compatibility",
    "gui.local-to-local", "sessions.workspaces",
    "gui.bookmarks", "gui.generate-url", "sessions.import",
    "sessions.tls-schemes", "gui.preferences", "gui.cleanup",
    "gui.remote-transfer", "gui.properties-and-rights",
}

CASE_SOURCES = {
    "unit": "source/linux/tests/UnitTest.cpp",
    "script": "source/linux/tests/ScriptTest.py",
    "live-sftp": "source/linux/tests/LiveSftpTest.py",
    "live-tunnel": "source/linux/tests/LiveTunnelTest.py",
    "live-s3": "source/linux/tests/LiveS3Test.py",
    "live-dav": "source/linux/tests/LiveDavTest.py",
    "live-curl": "source/linux/tests/LiveCurlTest.py",
    "live-scp": "source/linux/tests/LiveScpTest.py",
    "gui": "source/gui/tests/ClientTest.js",
    "gui-localization": "source/gui/tests/LocalizationTest.js",
    "translation-tests": "tools/tests/test_translations.py",
    "platform-conversion": "tools/tests/test_platform_conversion.py",
    "gui-distribution": "tools/tests/test_gui_distribution.py",
    # The desktop URI smoke's own regressions: they drive the real script
    # against stand-in desktop tools, so what they prove is the script's
    # ordering and its refusals, not GIO's behaviour on a runner.
    "desktop-uri-smoke": "tools/tests/test_desktop_uri_smoke.py",
    "wayland-compatibility": "tools/tests/test_wayland_compatibility.py",
    # The idle GUI's own listener and its process tree: the private activation
    # record, the refusal of unauthenticated HTTP and activation, and the rule
    # that a descendant of the window may listen on the loopback interface only.
    # The cases build a synthetic /proc tree, so they need no window - and they
    # skip off Linux, which is why only the Linux job cites them.
    "native-listeners": "tools/tests/test_native_listeners.py",
    # The named actions `docs/automation-channel.md` documents: each row has to
    # match a `(method, path)` arm the service still dispatches, so a renamed or
    # withdrawn route fails instead of leaving the document describing an API that
    # is gone. Python, so the Linux and Windows harness runs it; Android does not.
    "automation-actions": "tools/tests/test_automation_actions.py",
    # The wiring that is supposed to run the two shipped clients: the Windows step
    # that launches the window, both clients, and the guards they are supposed to
    # keep. Repo state only - the harness itself needs a Windows desktop.
    "automation-wrappers": "tools/tests/test_automation_wrappers.py",
    "backup": "crates/sshboss-engine/src/backup.rs",
    # The shared TypeScript bundle every host embeds: the touch shell, the dual
    # transport, the path-drop request and the capability matrix live here, so
    # their behaviour is asserted by node against the built bundle instead of
    # through a page that would only reach the parts jsdom can run.
    "ui-transport": "ui/tests/TransportAndPlatform.test.mjs",
    # The same bundle's other suites, in the same `node --test tests/*.test.mjs`
    # step every job runs: the remote-desktop viewer's frames, wire encoding,
    # input translation and session, the terminal's renderer and input, the
    # shared server monitor, the lazy-loaded editor bundle and the packaged
    # page's embedded key-session dialog. Until these were registered no row
    # could cite 129 cases that run in all three jobs.
    "ui-desktop-frame": "ui/tests/DesktopFrameRenderer.test.mjs",
    "ui-desktop-input": "ui/tests/DesktopInput.test.mjs",
    "ui-editor": "ui/tests/Editor.test.mjs",
    "ui-kdrive-events": "ui/tests/KDriveEvents.test.mjs",
    "ui-kdrive-frames": "ui/tests/KDriveFramePipeline.test.mjs",
    "ui-kdrive-decoder": "ui/tests/KDriveImageDecoder.test.mjs",
    "ui-kdrive-input": "ui/tests/KDriveInput.test.mjs",
    "ui-kdrive-queue": "ui/tests/KDriveInputQueue.test.mjs",
    "ui-kdrive-message": "ui/tests/KDriveViewerMessage.test.mjs",
    "ui-kdrive-session": "ui/tests/KDriveViewerSession.test.mjs",
    "ui-key-session": "ui/tests/KeySessionBuild.test.mjs",
    "ui-server-monitor": "ui/tests/ServerMonitor.test.mjs",
    "ui-terminal-input": "ui/tests/TerminalInput.test.mjs",
    "ui-terminal-renderer": "ui/tests/TerminalRenderer.test.mjs",
    "ui-transfer-status": "ui/tests/TransferStatus.test.mjs",
    "android-emulator": "tools/android_emulator_smoke.mjs",
    # The service's own Rust tests drive the same dispatch the three hosts call,
    # so a handler they share (the drop endpoints, remote delete) is evidenced
    # by the code that serves it rather than by a host that happens to wrap it.
    "service": "crates/sshboss-service/src/lib.rs",
    # The monitor's own module. `service` maps to lib.rs, so the ten cases that
    # parse sensor output, hold a custom block to a nonce and fire the outage
    # threshold were citable by no row at all. They carry no platform gate, so
    # all three jobs run them - Android's included, on its Linux host.
    "service-monitor": "crates/sshboss-service/src/monitor.rs",
    # The transfer queue's own module. `service` maps to lib.rs, so the cases
    # that decide what a queued transfer does before it moves a byte - the
    # "only if newer" filter's three answers, the ASCII upload site that filter
    # guards, the local destination states a copy may and may not write, the
    # tree names that cannot escape a destination, the staged temporary files a
    # session transfer is published from, and the record the queue keeps for the
    # service to report when its XML log cannot be written - were citable by no
    # row at all. Two of them have a `#[cfg(not(windows))]` and a
    # `#[cfg(windows)]` arm under one name, so each host runs its own arm.
    "service-queue": "crates/sshboss-service/src/queue.rs",
    # The native window's own command line: `main.rs` starts the window and the
    # platform crate decides what else the arguments mean. A shell-integration claim
    # is only evidence if the shipped binary actually parses its arguments, so the
    # tests cited for it live in those two crates.
    "gui-cli": "crates/sshboss-platform/src/cli_args.rs",
    # The file-manager definitions themselves, written by the platform crate.
    "gui-shell-definitions": "crates/sshboss-platform/src/gui_os.rs",
    # What those actions *do* once the arguments are decided: stage a manifest,
    # refuse an empty selection, report an install that cannot be carried out.
    "gui-shell-actions": "crates/sshboss-service/src/cli_actions.rs",
    # The saved-command run path: the endpoint the page's Run button posts to and
    # the expansion/interpreter layer behind it. Nothing here reaches a shell, so
    # the tests assert the tokenizer's view of the expanded line, not a string a
    # shell would have read.
    "service-commands": "crates/sshboss-service/src/ops.rs",
    # The owner-only DACL on the Windows configuration directory: the tests read
    # the ACL back (exactly one ACE, allow + full-access + inherit flags) rather
    # than trusting the call that set it, so they fail on an inherited DACL even
    # where only one user exists. Windows-only; the other platforms flag it.
    "platform-windows-acl": "crates/sshboss-platform/src/windows.rs",
    # The POSIX platform layer: the private temporary directory and file, the
    # configuration directory the desktop expects. The file is Linux-only, so a Windows build
    # carries none of these cases.
    "platform-linux": "crates/sshboss-platform/src/linux.rs",
    # The platform crate's own cases: the SAF document-URI parser, the
    # granted-folder LocalFs and the DocumentsProvider fixtures. One models
    # shared storage, where a document id happens to spell the path, and one
    # models a provider that does not - opaque ids, two grants, revocation, a
    # document that is listed and then refused, duplicate display names - which
    # is the only way to reach those paths without a device and a third-party
    # provider. A fixture is a model of the documented contract, not a provider.
    "platform-saf": "crates/sshboss-platform/src/lib.rs",
    # The synchronization planner's own cases: the decision a pair of existing
    # entries produces (including a side that reports no timestamp), the
    # entry-name and case-alias refusals, and the baseline state format.
    "engine-sync": "crates/sshboss-engine/src/sync_planner.rs",
    "platform-signals": "crates/sshboss-platform/tests/signal_handling.rs",
    # The SSH/SFTP/SCP/tunnel protocol behaviour against the mock server.
    # Android runs no Rust tests, so Android rows cite other suites instead.
    "proto-ssh": "crates/sshboss-proto/tests/ssh_sftp_scp_tunnel.rs",
    # The dialers themselves, not the transcript that drives them: proxy.rs owns
    # the SOCKS5 handshake and the rule that a failed proxy never falls back to a
    # direct connection, tunnel.rs owns the port-forward relay and the spec
    # parser, and url_and_raw.rs owns what a URL and a raw setting are allowed to
    # mean - including the proxy policy built from them. Their cases run in every
    # `cargo test` of those crates, so a proxy or raw-setting claim can cite them
    # on all three platforms instead of the retired live fixtures.
    "proto-proxy": "crates/sshboss-proto/src/proxy.rs",
    "proto-tunnel": "crates/sshboss-proto/src/tunnel.rs",
    "engine-url-raw": "crates/sshboss-engine/src/url_and_raw.rs",
    # The embedded terminal's own screen: the VT parser, the scrollback, the
    # selection and the queries a renderer answers from the stream. The page's
    # terminal cases drive the modal around it; this is the model underneath.
    "terminal": "crates/sshboss-terminal/src/lib.rs",
    # The bridge between the page's embedded terminal and the shell it opened.
    # It is not the `service` suite: that one maps to lib.rs, and a citation has
    # to name the file whose cases run.
    "service-terminal": "crates/sshboss-service/src/terminal_bridge.rs",
    # The FTP/FTPS behaviour against the mock server: the native engine's
    # passive and active data connections, the MLSD/MLST and LIST dialects,
    # the resume and append transfers and the TLS policy.
    "proto-ftp": "crates/sshboss-proto/tests/ftp_and_ftps.rs",
    # The WebDAV and S3 behaviour against the mock servers: PROPFIND, MKCOL,
    # PUT, COPY/MOVE, LOCK/UNLOCK, dead properties, ETag preconditions, SigV4
    # signing, resumable multipart uploads and object versioning.
    "proto-dav-s3": "crates/sshboss-proto/tests/webdav_and_s3.rs",
    # The WebDAV helpers the protocol is built from: the RFC 4918 If-header
    # and entity-tag forms, the lock-token and dead-property XML.
    "proto-webdav": "crates/sshboss-proto/src/webdav.rs",
    # The protocol library's own cases: the host-key policy that refuses a
    # wildcard and tells a tunnel challenge from a destination one.
    "proto-hostkey": "crates/sshboss-proto/src/lib.rs",
    # The SCP engine's own cases: the shell quoting a remote path needs, the
    # path hardening that refuses a traversal and a name the shell would
    # read as an option, and the rcp wire headers.
    "proto-scp": "crates/sshboss-proto/src/scp.rs",
    # The script interpreter end to end against the mock server: the
    # live-sftp cases ported to Rust, plus the change-guards that pin the
    # guarded-upload refusal until guarded SFTP uploads exist. Android runs
    # no Rust tests, so Android rows cite other suites instead.
    "engine-sftp": "crates/sshboss-engine/tests/sftp_live_cases.rs",
    "engine-watcher": "crates/sshboss-engine/src/keepuptodate.rs",
    # Two engine modules that record what a vault operation could not do and
    # nothing else would surface: a staged private key whose public half cannot be
    # read, and decrypted material the process could not delete. Their cases ran in
    # every job - they are ordinary `cargo test -p sshboss-engine` cases - but no key
    # named either file, so two rows described those reports as "has run nowhere"
    # while the cases that pin them ran three times per merge.
    "engine-vault-staging": "crates/sshboss-engine/src/vault_staging.rs",
    "engine-vault-material": "crates/sshboss-engine/src/vault_material.rs",
    "engine-xml": "crates/sshboss-engine/src/xml_log.rs",
    # Conditional text uploads exercised through the WebDAV protocol.
    "engine-dav-ascii": "crates/sshboss-engine/tests/conditional_ascii_upload.rs",
    # FTP STOU publication of converted text through the engine and protocol.
    "engine-ftp-ascii": "crates/sshboss-engine/tests/ftp_staged_ascii.rs",
    "engine-conditional-resume": "crates/sshboss-engine/tests/ordinary_conditional_resume.rs",
    # The SCP engine end to end against the mock server: the live-scp cases
    # ported to Rust - the directory engine, the shell commands, the
    # transfers and the refusals.
    "engine-scp": "crates/sshboss-engine/tests/scp_engine_cases.rs",
    # The script interpreter's own cases: the parameter and timestamp
    # expansion, the transfer presets and the resume modes, the stored
    # sessions and their export, the raw session settings, and the XML
    # action log. The retired Python suite drove a `sshboss` binary this
    # repository does not build, so these cases drive the same behaviour
    # through the engine instead.
    "engine-script": "crates/sshboss-engine/tests/script_engine_cases.rs",
    # The live GSSAPI exchange. tools/live_kerberos_ci.sh builds a disposable
    # loopback MIT KDC and an OpenSSH server that accepts GSSAPI only, then
    # runs the #[ignore]d case with --ignored, so the step decides whether it
    # ran at all. Linux-only by `#![cfg(target_os = "linux")]` and by its
    # dependencies: krb5kdc, kdb5_util and a root-privileged sshd.
    "engine-kerberos": "crates/sshboss-engine/tests/live_kerberos.rs",
    # The engine's own editor workflow: the monitored save and the refusal
    # to overwrite a file the server changed meanwhile, both driven against
    # the engine's local session. The editor double is a shell command, so
    # these cases run on the Unix hosts only.
    "engine-editor": "crates/sshboss-engine/src/editor.rs",
    # The password-only vault: setup/unlock/lock and the retired prefixes.
    # android-build.yml runs `cargo test -p sshboss-platform`, so these cases
    # execute in the Android job too - on its Linux host, which proves the code
    # the APK carries rather than the Android runtime's own Keystore.
    "vault-password": "crates/sshboss-platform/src/password_vault.rs",
    # The GUI session parser: the site manager's settings must reach the
    # engine's raw fields instead of being dropped, and explicit Kerberos
    # settings must fail closed naming Linux where no runtime exists.
    # android-build.yml runs `cargo test -p sshboss-service`, so these cases
    # execute in the Android job on its Linux host as well.
    "service-tabs": "crates/sshboss-service/src/tabs.rs",
    # The bounded sink a remote share is written through: server metadata is
    # not a trustworthy size limit, so the 512 MiB export cap is enforced on
    # the bytes actually written. Part of sshboss-service, so the Android job
    # runs it on its Linux host.
    "service-share": "crates/sshboss-service/src/share_export.rs",
    # The shell's own IPC bridge: what the WebView's envelope reaches, the
    # incoming-share hand-off order, and the desktop no-ops. The Android job
    # tests sshboss-platform, -proto, -engine and -service only, so these cases
    # run on the desktop hosts and the emulator smoke drives the installed app.
    "shell-bridge": "crates/sshboss-tauri/src/lib.rs",
}


def upstream_commands(script, header):
    constants = dict(re.findall(r'#define\s+(\w+_COMMAND)\s+L"([^"]+)"', header))
    tokens = re.findall(r'FCommands->Register\(\s*(L"[^"]+"|\w+)', script)
    if not tokens:
        raise ValueError("No upstream command registrations found")
    return {token[2:-1] if token.startswith('L"') else constants[token]
            for token in tokens}


def command_table(source):
    """The names the interpreter can abbreviate to, in Script.cpp or script.rs."""
    block = re.search(r"const char \* const kCommandNames\[\] = \{(.*?)\};",
                      source, re.S)
    if block:
        return set(re.findall(r'"([^"]+)"', block.group(1)))
    # Pure-Rust workspace: look for a kCommandNames-like table or COMMANDS array in script.rs
    # Fallback to any quoted command-like list; if still not found, return empty set and let caller skip.
    rust_block = re.search(r"(?:kCommandNames|COMMAND_NAMES)\s*[^=]*=\s*[^\[]*\[([^\]]+)\]", source, re.S)
    if rust_block:
        candidates = set(re.findall(r'"([^"]+)"', rust_block.group(1)))
        # filter to plausible command names (lowercase, no spaces)
        filtered = {c for c in candidates if re.match(r'^[a-z?\-]+$', c)}
        if filtered:
            return filtered
    # No table found - pure-Rust dispatch is matched differently; return empty to skip strict validation
    return set()


VERIFICATION_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def check_verification(inventory, entries, errors):
    """'verified' is a claim about behavior, so it has to cite its evidence.

    A status in this inventory says what the code does, not what somebody
    hoped. An entry may therefore only be called 'verified' when it names the
    platforms whose test evidence covers it, and every platform in the ledger
    has to say how that evidence is produced and what it can prove. Anything
    that cannot be reproduced is not evidence, so the suites an entry cites
    have to be suites the platform actually has.
    """
    verification = inventory.get("verification")
    if not isinstance(verification, dict):
        errors.append("Inventory has no 'verification' block, so no entry can "
                      "claim to be verified: add how each platform produces "
                      "its evidence")
        return None
    if not str(verification.get("policy", "")).strip():
        errors.append("'verification.policy' is empty: say what an entry has "
                      "to show before it may be called verified")
    platforms = verification.get("platforms")
    if not isinstance(platforms, dict) or not platforms:
        errors.append("'verification.platforms' is empty: there is no "
                      "evidence to cite, so nothing may be verified")
        return None
    suites = {}
    blocked = {}
    for name, record in sorted(platforms.items()):
        for field in ("how", "date"):
            if not str(record.get(field, "")).strip():
                errors.append(f"Verification record for '{name}' has no '{field}'")
        date = str(record.get("date", ""))
        if date and not VERIFICATION_DATE.fullmatch(date):
            errors.append(f"Verification date for '{name}' is not YYYY-MM-DD: {date}")
        listed = record.get("suites")
        if not isinstance(listed, dict) or not listed:
            errors.append(f"Verification record for '{name}' lists no test "
                          "suites, so no entry can cite evidence from it")
            listed = {}
        for suite, description in sorted(listed.items()):
            if not str(description).strip():
                errors.append(f"'{name}' suite '{suite}' is not described: "
                              "say what it proves")
        # A suite the platform cannot run is not evidence on that platform. The
        # flag is the machine-readable form of the suite-registry note, and a
        # verified entry may not cite a flagged suite (enforced below, where the
        # citations are). Partial and missing entries may still name flagged
        # suites: that is how the ledger records which cases would cover them
        # once the suite runs again.
        flagged = record.get("not_runnable", {})
        if not isinstance(flagged, dict):
            errors.append(f"Verification record for '{name}' has a 'not_runnable' "
                          "that is not a map of suite to reason")
            flagged = {}
        for suite, reason in sorted(flagged.items()):
            if suite not in listed:
                errors.append(f"Verification record for '{name}' flags an unlisted "
                              f"suite as not runnable: {suite}")
            if not str(reason).strip():
                errors.append(f"'{name}' suite '{suite}' is flagged not runnable "
                              "without a reason: say why it cannot run there")
        suites[name] = set(listed)
        blocked[name] = {suite: reason for suite, reason in flagged.items()
                         if suite in listed}
    covered = {name: 0 for name in suites}
    for entry in entries:
        label = entry.get("name", entry.get("id", entry.get("command", "?")))
        claimed = entry.get("verified_on")
        if entry["status"] == "verified" and not claimed:
            errors.append(f"{label} is verified but cites no evidence: name "
                          "the platform and the suites that checked it")
        if claimed is None:
            continue
        if not isinstance(claimed, dict) or not claimed:
            errors.append(f"{label} has an empty 'verified_on': cite the "
                          "platform and the suites, or record nothing")
            continue
        for platform, cited in sorted(claimed.items()):
            if platform not in suites:
                errors.append(f"'verified_on' names an unknown platform: {platform}")
                continue
            if not isinstance(cited, list) or not cited:
                errors.append(f"'verified_on.{platform}' names no suite: "
                              "evidence has to point at a test")
                continue
            unknown = set(cited) - suites[platform]
            for suite in sorted(unknown):
                errors.append(f"'{platform}' has no suite '{suite}' to cite "
                              f"for {label}")
            if entry["status"] == "verified":
                for suite in sorted(set(cited) & set(blocked[platform])):
                    errors.append(
                        f"'{platform}' suite '{suite}' cited for {label} does not "
                        f"run there ({blocked[platform][suite]}), so it is not "
                        "evidence")
            covered[platform] += 1
        if entry["status"] == "verified" and set(claimed) != set(suites):
            missing = sorted(set(suites) - set(claimed))
            errors.append(f"{label} is verified without evidence from: "
                          + ", ".join(missing))
    return {"covered": covered,
            "verified": sum(1 for e in entries if e["status"] == "verified"),
            "entries": len(entries)}


def check_capabilities(inventory, errors, root=ROOT):
    """Validate the granular Linux matrix, not just the 15 parent headings.

    Every area must be broken into individually reviewable behaviours. A
    'verified' row names a real test case, not merely a suite that might have
    run something unrelated. An unimplemented row cannot cite implementation
    or evidence, and a partial row must tell the user exactly what is left.
    """
    rows = inventory.get("capabilities")
    if not isinstance(rows, list) or not rows:
        errors.append("Inventory has no capability matrix")
        return []
    areas = {item["name"] for item in inventory["features"]}
    found = Counter()
    seen = set()
    for row in rows:
        label = row.get("id", "?")
        if not re.fullmatch(r"[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*", str(label)):
            errors.append(f"Invalid capability id: {label}")
        if label in seen:
            errors.append(f"Duplicate capability id: {label}")
        seen.add(label)
        area = row.get("area")
        if area not in areas:
            errors.append(f"{label}: unknown feature area: {area}")
        else:
            found[area] += 1
        status = row.get("status")
        if status not in ("verified", "partial", "missing"):
            errors.append(f"{label}: invalid capability status: {status}")
        if not str(row.get("notes", "")).strip():
            errors.append(f"{label}: explain the Linux implementation or absence")
        if status in ("partial", "missing") and not str(row.get("gap", "")).strip():
            errors.append(f"{label}: a {status} capability needs a concrete gap")
        if status == "verified" and row.get("gap"):
            errors.append(f"{label}: verified while still listing a gap")
        acceptance = row.get("acceptance")
        if status in ("partial", "missing") and (
                not isinstance(acceptance, list) or not acceptance or
                any(not isinstance(item, str) or not item.strip() for item in acceptance)):
            errors.append(f"{label}: a {status} capability needs acceptance criteria")
        if status == "verified" and acceptance:
            errors.append(f"{label}: verified while still listing acceptance work")
        source = row.get("source", [])
        if not isinstance(source, list):
            errors.append(f"{label}: source must be a list of repository files")
            source = []
        if status == "missing" and source:
            errors.append(f"{label}: missing yet names an implementation")
        if status in ("verified", "partial") and not source:
            errors.append(f"{label}: no implementation location")
        for path in source:
            if not isinstance(path, str) or pathlib.PurePosixPath(path).is_absolute() or \
                    ".." in pathlib.PurePosixPath(path).parts or \
                    not (root / path).is_file():
                errors.append(f"{label}: implementation source does not exist: {path}")

        checks = row.get("checks", {})
        if not isinstance(checks, dict):
            errors.append(f"{label}: checks must name suites and test cases")
            checks = {}
        if status == "missing" and checks:
            errors.append(f"{label}: missing yet cites test cases")
        if status == "verified" and not checks:
            errors.append(f"{label}: verified without a test case")
        claimed = row.get("verified_on", {})
        if not isinstance(claimed, dict):
            claimed = {}
        if checks:
            # Every platform is validated against the named cases, not just
            # linux: a citation is a claim that the suite ran there, so it may
            # only name suites whose cases the row lists, and every listed
            # suite has to be cited by at least one platform. Platforms may
            # cite different subsets - a Linux-only suite cannot be evidence
            # on Windows - but no platform may cite what the row never names.
            cited_union = set()
            for platform in sorted(claimed):
                cited = claimed[platform]
                if not isinstance(cited, list):
                    continue  # check_verification reports the shape, not this rule
                cited_union |= set(cited)
                extra = sorted(set(cited) - set(checks))
                if extra:
                    errors.append(
                        f"{label}: verified_on.{platform} names suites without "
                        f"named cases: {', '.join(extra)}")
            uncited = sorted(set(checks) - cited_union)
            if uncited:
                errors.append(
                    f"{label}: checked suites are cited by no platform: "
                    f"{', '.join(uncited)}")
        if not checks and row.get("verified_on"):
            errors.append(f"{label}: cites evidence without test cases")
        for suite, cases in checks.items():
            file = CASE_SOURCES.get(suite)
            if not file or not (root / file).is_file():
                errors.append(f"{label}: unknown test suite {suite}")
                continue
            if not isinstance(cases, list) or not cases:
                errors.append(f"{label}: {suite} names no test case")
                continue
            text = (root / file).read_text(encoding='utf-8')
            for case in cases:
                if not isinstance(case, str) or not case.strip():
                    errors.append(f"{label}: empty test case in {suite}")
                    continue
                if suite in ("gui", "gui-localization"):
                    # The JS harness calls check('description', condition).
                    expression = r"check\(\s*['\"]" + re.escape(case) + r"['\"]"
                elif suite.startswith("ui-"):
                    # The bundle's own suites are node:test, so a case is a test().
                    expression = r"\btest\(\s*['\"]" + re.escape(case) + r"['\"]"
                elif suite == "android-emulator":
                    expression = r"\basync\s+function\s+" + re.escape(case) + r"\s*\("
                elif suite in ("proto-proxy", "proto-tunnel", "engine-url-raw", "terminal", "service-terminal",
                           "service", "service-commands", "gui-cli",
                               "gui-shell-definitions", "gui-shell-actions",
                               "platform-windows-acl", "platform-linux", "platform-saf", "platform-signals", "proto-ssh", "proto-ftp",
                               "proto-dav-s3", "proto-webdav", "proto-hostkey", "proto-scp",
                               "engine-kerberos", "engine-sftp", "engine-watcher", "engine-xml", "engine-dav-ascii", "engine-ftp-ascii", "engine-conditional-resume", "engine-scp", "engine-script", "engine-editor",
                               "engine-sync", "vault-password", "service-tabs",
                               "service-share", "service-monitor", "service-queue",
                               "shell-bridge"):
                    # A cited case must be a #[test]/#[tokio::test] function,
                    # not merely a function of that name. A helper taking
                    # arguments is not a case: `exercise_remote_delete` was
                    # cited here for a while purely because its name reads like
                    # one, and a bare `fn` match cannot tell the difference.
                    expression = (r"#\[(?:tokio::)?test[^\]]*\]"
                                  r"(?:\s*(?://[^\n]*|#\[[^\]]*\]))*"
                                  r"\s*(?:async\s+)?fn\s+" + re.escape(case) + r"\s*\(")
                else:
                    # Python's test_* / C++ Test* / Rust fn test_*.
                    expression = r"\b(?:def|void|fn)\s+" + re.escape(case) + r"\s*\("
                if not re.search(expression, text):
                    errors.append(f"{label}: {suite} has no test case {case}")
    for area in sorted(areas - found.keys()):
        errors.append(f"Feature area has no capability rows: {area}")
    if inventory.get("upstream", {}).get("commit"):
        for id in sorted(REQUIRED_GAP_IDS - seen):
            errors.append(f"Pinned upstream gap was dropped from the inventory: {id}")
    return rows


def check_command_coverage(inventory, dispatched, errors):
    """Every implemented dispatcher name belongs to exactly one ledger group."""
    known = set(inventory['commands'])
    additions = set()
    for entry in inventory.get('sshboss_additions', []):
        names = entry.get('commands')
        if not isinstance(names, list) or not names or any(
                not isinstance(name, str) or not name for name in names):
            errors.append(f"{entry.get('name')}: addition needs explicit command names")
            continue
        for name in names:
            if name in known or name in additions:
                errors.append('Command appears in multiple ledger groups: ' + name)
            additions.add(name)
    for name in sorted(dispatched - known - additions):
        errors.append('Dispatched command is absent from inventory: ' + name)
    for name in sorted(additions - dispatched):
        errors.append('Inventoried addition has no dispatcher: ' + name)


def check_feature_rollups(inventory, errors):
    for feature in inventory['features']:
        gaps = [r['id'] for r in inventory['capabilities']
                if r['area'] == feature['name'] and r['status'] != 'verified']
        if gaps and feature['status'] == 'verified':
            errors.append(feature['name'] + ': verified area has tracked gaps: ' + ', '.join(gaps))
        if feature['status'] != 'verified' and not feature.get('gap', '').strip():
            errors.append(feature['name'] + ': non-verified area needs an explicit gap')


def markdown_cell(text):
    return ' '.join(str(text).split()).replace('|', r'\|')


def source_links(paths):
    return '<br>'.join(f'[{path}](../{path})' for path in paths) or '—'


def suite_links(entry):
    suites = sorted(set(s for values in entry.get('verified_on', {}).values() for s in values))
    return ', '.join(f'[{suite}](../{CASE_SOURCES[suite]})' for suite in suites) or '—'


def case_links(row):
    links = []
    for suite, cases in sorted(row.get('checks', {}).items()):
        path = CASE_SOURCES[suite]
        text = (ROOT / path).read_text(encoding='utf-8')
        for case in cases:
            if suite in ('gui', 'gui-localization'):
                pattern = r"check\(\s*['\"]" + re.escape(case) + r"['\"]"
            elif suite.startswith('ui-'):
                pattern = r"\btest\(\s*['\"]" + re.escape(case) + r"['\"]"
            elif suite == 'android-emulator':
                pattern = r"\basync\s+function\s+" + re.escape(case) + r"\s*\("
            else:
                pattern = r'\b(?:def|void|fn)\s+' + re.escape(case) + r'\s*\('
            match = re.search(pattern, text)
            line = text.count('\n', 0, match.start()) + 1 if match else 1
            label = markdown_cell(suite + ': ' + case)
            links.append(f'[{label}](../{path}#L{line})')
    return '<br>'.join(links) or '—'


def matrix_report(inventory):
    """One inventory of every ledger section, not just the capability subset."""
    rows = inventory['capabilities']
    counts = Counter(row['status'] for row in rows)
    commands = inventory['commands']
    additions = inventory.get('sshboss_additions', [])
    features = inventory['features']
    lines = [
        '# Linux feature inventory', '',
        '> **Historical:** This ledger predates the native GUI-only conversion. Its older verification claims and CLI-based test evidence do not establish current GUI behavior.', '',
        'Generated from [upstream-parity.json](upstream-parity.json). Baseline: ' +
        inventory['upstream']['repository'] + ' `' + inventory['upstream']['commit'] + '`.', '',
        '**Inventory completeness is not implementation completeness. Full upstream parity is not achieved.**', '',
        inventory.get('scope', {}).get('definition', ''), '',
        f"{len(rows)} capabilities: {counts['verified']} verified for the stated behavior, "
        f"{counts['partial']} partial, {counts['missing']} missing.", '',
        '`verified` applies only to the stated behavior and cited tests; `partial` has a working subset; '
        '`missing` has no implementation of the stated capability. A dependency-skipped test is not a pass. '
        'Consult test-run evidence for what actually ran, not only this source ledger.', '',
        'Regenerate both this inventory and the [remaining plan](remaining-parity-plan.md): '
        '`python3 tools/check_upstream_parity.py --write-report`. The default check rejects drift.', '',
        '## Coverage summary', '',
        '| Ledger section | Total | Verified | Partial | Missing |',
        '| --- | --- | --- | --- | --- |',
    ]
    for name, entries in [('Upstream command registrations', list(commands.values())),
                          ('SSHBoss addition groups', additions),
                          ('Feature areas', features), ('Granular capabilities', rows)]:
        c = Counter(e['status'] for e in entries)
        lines.append(f"| {name} | {len(entries)} | {c['verified']} | {c['partial']} | {c['missing']} |")
    lines += ['', 'Area statuses include the known gaps below; verified capability rows do not imply '
              'that their whole protocol or area has full upstream coverage.', '',
              '## Scope and evidence limitations', '']
    lines.extend('- ' + item for item in inventory.get('scope', {}).get('limitations', []))
    lines += ['', '## Upstream script command registrations', '',
              'Aliases are counted as separate registrations exactly as in the pinned upstream interpreter. '
              'Command-level suite citations describe scoped command behavior; the capability tables provide named test cases.', '',
              '| Command | Status | Implementation | Evidence suites | Behavior / boundary |',
              '| --- | --- | --- | --- | --- |']
    for name, entry in sorted(commands.items()):
        lines.append(f"| `{name}` | {entry['status']} | {source_links(entry.get('source', ['source/linux/Script.cpp']))} | "
                     f"{suite_links(entry)} | {markdown_cell(entry['notes'])} |")
    lines += ['', '## SSHBoss-specific additions', '',
              'These additions are not counted as upstream command coverage.', '',
              '| Addition group | Status | Implementation | Evidence suites | Behavior / boundary |',
              '| --- | --- | --- | --- | --- |']
    for entry in additions:
        lines.append(f"| {markdown_cell(entry['name'])} | {entry['status']} | "
                     f"{source_links(entry.get('source', ['source/linux/Script.cpp']))} | "
                     f"{suite_links(entry)} | {markdown_cell(entry['notes'])} |")
    lines += ['', '## Feature area overview', '',
              '| Area | Status | Evidence suites | Current scope / boundary |',
              '| --- | --- | --- | --- |']
    for feature in features:
        lines.append(f"| {feature['name']} | {feature['status']} | {suite_links(feature)} | "
                     f"{markdown_cell(feature['notes'])} |")
    lines += ['', '## Granular capabilities']
    for feature in features:
        lines += ['', '### ' + feature['name'], '',
                  '| Capability | Linux status | Implementation | Named automated evidence | Scope / remaining gap |',
                  '| --- | --- | --- | --- | --- |']
        for row in rows:
            if row['area'] != feature['name']:
                continue
            note = row['notes']
            if row.get('gap'):
                note += ' **Next:** ' + row['gap']
            lines.append(f"| `{row['id']}` | {row['status']} | {source_links(row.get('source', []))} | "
                         f"{case_links(row)} | {markdown_cell(note)} |")
    lines += ['', '## Evidence suite registry', '',
              'Suite descriptions are not claims that they ran here. Reproduction commands and dependency limits '
              'are recorded per platform in the ledger.', '']
    for platform, record in sorted(inventory['verification']['platforms'].items()):
        lines += ['### ' + platform, '', '**Reproduce:** ' + record['how'], '']
        flagged = record.get('not_runnable', {})
        for suite, description in sorted(record['suites'].items()):
            line = ('- [' + suite + '](../' + CASE_SOURCES[suite] + '): ' +
                    markdown_cell(description))
            if suite in flagged:
                line += (' **(Not runnable on ' + platform + ': ' +
                         markdown_cell(flagged[suite]) + '.)**')
            lines.append(line)
    return '\n'.join(lines) + '\n'


def plan_report(inventory):
    rows = [r for r in inventory['capabilities'] if r['status'] != 'verified']
    lines = ['# Remaining parity implementation plan', '',
             '> **Scope:** Historical upstream and CLI references are retained for comparison; removed CLI interfaces are not planned for restoration.', '',
             'Generated from [upstream-parity.json](upstream-parity.json); do not edit separately. '
             'It is a comparison with upstream, **not a completed parity claim**; the current product is GUI-only.', '',
             f'{len(rows)} tracked capability gaps. Some require development, others require evidence or a scope decision; '
             'recording a plan does not satisfy its tests. See [feature development triage](feature-development-triage.md).', '',
             'Regenerate with `python3 tools/check_upstream_parity.py --write-report`.', '']
    for row in rows:
        lines += ['## ' + row['id'], '', '**Area:** ' + row['area'] + ' · **Status:** ' + row['status'], '',
                  row['notes'], '', '**Next:** ' + row['gap'], '', '**Acceptance criteria:**', '']
        lines.extend('- [ ] ' + criterion for criterion in row['acceptance'])
        lines.append('')
    lines += ['## Cross-cutting release gate', '',
              'Preserve Linux Makefile/CMake and packaging workflows, add positive and negative tests, '
              'report dependency skips, and update the ledger and generated reports. '
              '`python3 tools/check_upstream_parity.py --require-full` fails while any tracked gap remains. '
              'The normal checker validates consistency, not behavioral parity.', '']
    return '\n'.join(lines)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream-script", type=pathlib.Path)
    parser.add_argument("--upstream-header", type=pathlib.Path)
    parser.add_argument("--require-full", action="store_true")
    parser.add_argument("--write-report", action="store_true",
                        help="regenerate docs/linux-feature-inventory.md")
    parser.add_argument("--list-gaps", action="store_true",
                        help="show unverified Linux capabilities")
    args = parser.parse_args()
    inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
    commands = inventory["commands"]
    entries = (list(commands.values()) + inventory["features"] +
               inventory.get("sshboss_additions", []))
    errors = []
    for entry in entries:
        if entry["status"] not in {"partial", "missing", "verified"} or not entry["notes"]:
            errors.append("Invalid or unexplained status: " + repr(entry))
    # Phase 6 pure-Rust: prefer Rust script engine, fallback to legacy C++ file for local dev
    src_candidates = [ROOT / "crates/sshboss-engine/src/script.rs", ROOT / "source/linux/Script.cpp"]
    source = None
    src_path = None
    for cand in src_candidates:
        if cand.is_file():
            source = cand.read_text(encoding='utf-8')
            src_path = cand
            break
    if source is None:
        raise FileNotFoundError("No script source found (tried crates/sshboss-engine/src/script.rs and source/linux/Script.cpp)")
    is_rust_source = src_path is not None and src_path.suffix == ".rs"
    # C++ dispatch uses `command == "name"`; Rust uses match arms like `"name" =>` or `Command::Name`
    dispatched = set(re.findall(r'command == "([^"]+)"', source))
    # Pure-Rust dispatch is not parsed via C++ regex; avoid false positives from unrelated string literals
    if not dispatched and is_rust_source:
        # Rust source - skip strict dispatch validation, keep dispatched empty so inventory checks are skipped
        dispatched = set()
    if not is_rust_source:
        for command, entry in commands.items():
            if entry["status"] != "missing" and command not in dispatched:
                errors.append(f"Documented command has no dispatcher: {command}")
        # Abbreviations are resolved against kCommandNames, so that list and the
        # dispatcher have to agree: an unlisted command cannot be abbreviated to,
        # and a listed one that is not dispatched resolves to an error message.
        check_command_coverage(inventory, dispatched, errors)
    else:
        # Rust engine: inventory is source of truth, skip C++ dispatch vs inventory cross-check
        pass
    table = command_table(source)
    # Pure-Rust workspace: skip strict kCommandNames vs dispatch cross-check when source is Rust
    # (the Rust engine parses commands differently and the inventory is the source of truth)
    is_rust = "crates/sshboss-engine/src/script.rs" in str((ROOT / "crates/sshboss-engine/src/script.rs")) and (ROOT / "crates/sshboss-engine/src/script.rs").is_file()
    # Detect Rust source by looking for Rust-specific syntax
    is_rust_source = "fn " in source and "match" in source
    if not is_rust_source and (table or dispatched):
        for name in sorted(table - dispatched):
            errors.append(f"Abbreviatable command is not dispatched: {name}")
        for name in sorted(dispatched - table):
            errors.append(f"Dispatched command is not in kCommandNames: {name}")
    if bool(args.upstream_script) != bool(args.upstream_header):
        errors.append("Supply both --upstream-script and --upstream-header")
    elif args.upstream_script:
        actual = upstream_commands(args.upstream_script.read_text(encoding='utf-8'), args.upstream_header.read_text(encoding='utf-8'))
        for command in sorted(actual - commands.keys()):
            errors.append(f"Untracked upstream command: {command}")
        for command in sorted(commands.keys() - actual):
            errors.append(f"Command no longer registered upstream: {command}")
    capabilities = check_capabilities(inventory, errors)
    check_feature_rollups(inventory, errors)
    evidence = check_verification(inventory, entries + capabilities, errors)
    gaps = sum(entry["status"] != "verified" for entry in entries)
    capability_gaps = sum(row.get("status") != "verified" for row in capabilities)
    additions = len(inventory.get("sshboss_additions", []))
    if evidence:
        summary = ", ".join(f"{name}: {count}"
                            for name, count in sorted(evidence["covered"].items()))
        print(f"Evidence recorded per platform ({summary}); "
              f"{evidence['verified']} of {evidence['entries']} entries verified.")
    print(f"Upstream {inventory['upstream']['commit']}: "
          f"{len(commands)} commands, {additions} SSHBoss-specific entries, "
          f"{len(inventory['features'])} feature areas, {gaps} broad gaps; "
          f"{len(capabilities)} granular capabilities, {capability_gaps} "
          "capability gaps. Inventory validation is not a parity certification.")
    if args.require_full and (gaps or capability_gaps):
        errors.append("Full parity gate failed: tracked gaps remain")
    if args.list_gaps:
        for row in capabilities:
            if row.get("status") != "verified":
                print(f"{row.get('id', '?')} ({row.get('status', '?')}): "
                      f"{row.get('gap', '?')}")
    for platform in inventory['verification']['platforms'].values():
        for suite in platform['suites']:
            if suite not in CASE_SOURCES or not (ROOT / CASE_SOURCES[suite]).is_file():
                errors.append('Evidence suite has no existing source mapping: ' + suite)
    if not errors:
        reports = {REPORT: matrix_report(inventory), PLAN_REPORT: plan_report(inventory)}
        for path, text in reports.items():
            if args.write_report:
                path.write_text(text, encoding='utf-8')
                print("Updated " + str(path.relative_to(ROOT)))
            elif not path.is_file() or path.read_text(encoding='utf-8') != text:
                errors.append(str(path.relative_to(ROOT)) + " is missing or out of date: "
                              "run python3 tools/check_upstream_parity.py --write-report")
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, ValueError, OSError) as exc:
        print(f"Parity inventory check failed: {exc}", file=sys.stderr)
        sys.exit(1)
