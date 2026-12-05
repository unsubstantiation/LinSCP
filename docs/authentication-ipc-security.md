# Authentication and local IPC boundaries

- SSH host keys for the destination and jump host are checked independently.
  File-transfer jump relays for FTP, WebDAV and S3 listen only on loopback and
  require a freshly generated per-relay SOCKS5 credential. Unauthenticated and
  wrong-password clients are refused. Active relay connections are closed when
  the relay stops. This does not isolate the relay from a privileged process or
  a process that can inspect the application's memory; other users may still
  attempt denial of service. An explicitly requested SSH local port accepts only
  the source endpoint reserved by the client, rather than whichever process
  connects first. External desktop-viewer port forwards are a separate,
  unauthenticated loopback interface and require a trusted local environment:
  for the length of the idle lease another local process can connect to the
  forwarded desktop. What it cannot do is choose a destination - the forward
  dials only the configured endpoint and never reads a target out of the
  client's bytes, so a SOCKS or HTTP request sent to it arrives at that endpoint
  as opaque data instead of turning the authenticated jump host into an open
  proxy.
- SSH SOCKS5 proxies with a configured username require username/password
  negotiation; a proxy that selects no-auth is refused. No configured proxy is
  silently retried as a direct connection after a failed proxy handshake.
  Explicit localhost bypass and user-specified proxy exclusion rules still
  intentionally permit direct connections; malformed explicit localhost policy
  and proxy ports are rejected instead of silently using a default. Rules are evaluated for the actual
  network hop (the jump host when present), and loopback IPs are parsed rather
  than inferred from a hostname prefix. Local-command proxy templates execute
  a shell by design; the destination substituted into them rejects shell syntax.
- Linux GSSAPI and Windows SSPI request mutual authentication; the negotiated
  context must confirm it before a MIC is generated. Delegation is off unless
  explicitly enabled and can expose renewable credentials to the server. The
  destination GSSAPI setting does not enable GSSAPI to the SSH jump host.
  Kerberos key exchange and Android system GSSAPI remain unsupported. On a
  Windows host with no reachable KDC, SSPI is tested never to report a completed
  context - and therefore never to emit an RFC 4462 MIC - for a realm that does
  not exist, including when it is fed truncated or hostile input tokens.
  Production KDCs, cross-realm behavior, Windows AD authentication and
  independent review of delegated credential handling remain necessary.
- The consolidated [threat models and lifecycle policies](threat-model-and-lifecycle-policies.md)
  cover viewer/tunnel combinations, vault-held credentials, Kerberos and
  temporary S3 session tokens, including the residual risks this summary accepts.
- Tauri IPC is in-process, not a general HTTP API. Capabilities list only local
  application windows, and the packaged CSP restricts connect-src to the IPC
  endpoints. Static policy tests are not proof against cross-origin IPC or
  local-process attacks. The UI currently permits inline scripts and event
  handlers, so CSP is not an XSS boundary: untrusted server-provided text must
  remain inert. Packaged Android emulator tests cover selected rendered data and
  native command refusals; the packaged Linux and Windows GUI smokes check the
  live IPC entry point (see below). Untrusted navigation in a packaged desktop
  WebView, active child processes, other rendering surfaces and physical devices
  still require packaged-runtime testing.

## Chunk 5 boundary tests

**Packaged desktop IPC.** `tools/check_native_listeners.py` (Linux, run against
the installed GUI under X11 and again under headless Weston) and
`tools/check_windows_native_listeners.ps1` (Windows, run against the packaged
`sshboss-gui.exe` from `tools/windows_container_gui_smoke.ps1`) assert one
contract on both platforms: the activation record is owner-only, the GUI process
listens on exactly that loopback port, no process in its tree - WebView helpers
included - binds a routable address, and unauthenticated HTTP plus wrong-token
`ACTIVATE` requests receive no reply. The Linux checker was the half that did not
do this: until it was rewritten it read one pid's descriptors, so a helper the
window spawned could have published a listener and the check would have passed -
and this paragraph described the tree rule anyway. It now walks
`/proc/<pid>/task/*/children` to the bottom of the tree, holds a descendant to the
loopback interface (the window itself to the activation socket alone), samples the
tree for three seconds as well as at the idle moment, and prints what it audited;
`tools/tests/test_native_listeners.py` pins the walk against a synthetic `/proc`,
including a grandchild, a cycle and a child that exits mid-walk. The Windows smoke additionally checks that
a forcibly exited instance leaves no usable endpoint, that a restart publishes a
fresh token, and that a second launch hands off to the primary and exits instead
of opening another listener
([run 46349575233](https://github.com/unsubstantiation/SSHBoss/actions/runs/46349575233)).
That Windows harness reads back every field it types through UI Automation before
it asserts on the result, so a focus race reports the field it did fill instead of
turning into a timeout on a later vault assertion - which is what an unmodified
run of this same smoke reported once
([run 46357101089](https://github.com/unsubstantiation/SSHBoss/actions/runs/46357101089)).
These are entry-point smoke checks: they do not isolate the IPC from another
process running as the same user, and they do not place hostile content in the
WebView.

**Packaged Android surface.** The Android app has no activation socket - its IPC
is the in-process bridge - so `tools/check_android_listeners.py` requires the
installed package to own no TCP listener at all while it is idle: once straight
after launch, and again after the emulator smoke's transfers, tabs and vault
work ([run 46363650298](https://github.com/unsubstantiation/SSHBoss/actions/runs/46363650298)).
Listeners are attributed through the UID column of `/proc/net/tcp` and
`/proc/net/tcp6`, because `/proc/<pid>/fd` cannot be read across UIDs on a
device; the WebView's sandboxed renderers run under isolated UIDs that Android
denies the INTERNET permission, so they cannot own a socket. The claim is about
the idle surface, not that the application never listens: active FTP (PORT/EPRT)
binds the interface it talks to the server from for the length of one data
transfer, and tunnels and port forwards bind loopback, both by user choice.
Because an attribution filter that matched nothing would pass for the wrong
reason, the harness hands the check the port it reversed through adb, and the
check fails unless adbd appears listening on it as somebody else. The artifact
that actually ships is checked the same way by `tools/android_release_launch_check.sh`,
which already refused a debuggable package and now also refuses a
`webview_devtools_remote_<pid>` socket - the inspection channel the smoke test
drives, enabled only under `BuildConfig.DEBUG`, whose absence in a release build
is what keeps the vault window unscriptable by whoever can reach the device - and
then runs the listener check against a control port it reverses itself. Those
release assertions run where a signed APK is built rather than on every branch
push, so branch CI proves the debug build's surface and the static tests in
`tools/tests/test_android_release_signing.py` keep the release script honest.

**Private file permissions.** On Windows every atomically written private file
now receives its own protected owner-only DACL at creation instead of inheriting
its parent's, so the activation record (which holds the IPC token), exported keys
and desktop ticket files do not depend on the directory they land in. Shell
integration writes the same way and no longer rewrites the permissions of
directories belonging to Explorer, Dolphin, Files or Nemo; the definitions
themselves stay owner-only.

**Untrusted peer output.** A listing name is the server's text, so recursive
downloads and the script engine's `get` refuse any name that is not a single file
name (`../escape`, an absolute path, an embedded separator, a control character) -
the rule the GUI transfer queue already enforced - and refuse instead of writing
outside the chosen directory. RDP, VNC and SPICE launch tickets built from an
endpoint that is not a plain `host:port` carry no viewer and no argv, and the
launcher refuses a ticket with no command line rather than starting a viewer with
arguments this build did not construct. A hostile listing (name, symlink target,
date, permissions) renders as inert text in the built page
(`source/gui/tests/ClientTest.js`) and in the packaged Android WebView.

**Packaged WebView navigation.** A SSHBoss window may show exactly one document:
the application's own. `crates/sshboss-tauri/src/navigation.rs` decides that from
a parsed URL rather than from a prefix - the bundled origin (`tauri://localhost`
on Linux and macOS, `https://tauri.localhost` on Windows and Android), a `blob:`
URL whose embedded origin is that same origin, which is how the page hands an
encrypted backup or a desktop ticket to the download manager, and, in a debug
build only, a loopback development server. Remote origins, same-scheme lookalikes
(`https://tauri.localhost.evil.example.test`), `javascript:`, `data:`, `file:`
and a bare `blob:` are refused. The predicate is registered as a plugin and not
as a builder hook because Tauri creates the window declared in
`tauri.conf.json` before `setup` runs: a builder-level `on_navigation` would have
covered every window this repository builds and missed the main one, while a
plugin is consulted for every webview the shell creates. On the page side, a
desktop launch answer that carries a `url` or `gateway` field is reported as text
instead of `window.open`, so a service answer cannot become a navigation.

Three layers back the guard, because no single one of them reaches an engine
callback: the predicate's unit tests need no WebView toolkit installed;
`tools/tests/test_native_ipc_policy.py` asserts that the guard is a plugin, that
no configured window enables `onNewWindow` (Tauri denies new windows by default,
and an allowance would put remote content in a SSHBoss-labelled window that
capability globs such as `main*` already cover), and that the shipped pages hold
no `window.open`, `location.href =`, `location.assign(` or `location.replace(`
sink; and `source/gui/tests/ClientTest.js` drives a launch answer carrying both
fields through the built page and requires text, no opened window and an unmoved
document. The packaged Android smoke then drives a real `location.href`
assignment and a real `window.open` through the installed APK's WebView and
requires the document, its Tauri transport and the single page target to be
unchanged afterwards
([run 46357101089](https://github.com/unsubstantiation/SSHBoss/actions/runs/46357101089)),
and the packaged Linux and Windows smokes ran the same build again with the guard
registered
([run 46358255208](https://github.com/unsubstantiation/SSHBoss/actions/runs/46358255208)).

**Proxy policy.** Malformed explicit localhost policy and malformed, zero or
out-of-range proxy ports are rejected rather than silently becoming "bypass
localhost" or port 1080, and a failing proxy is tested not to fall back to a
direct connection for either the ordinary or the guarded WebDAV client
([run 46345170515](https://github.com/unsubstantiation/SSHBoss/actions/runs/46345170515)).
Local-command proxy templates still execute a shell by design; the destination
substituted into them rejects shell metacharacters.

**Reproducing it.** Every packaged surface described above ran together at one commit in [run 46373659761](https://github.com/unsubstantiation/SSHBoss/actions/runs/46373659761): the portable Linux GUI with its listener check under X11 and the packaged-GUI smoke on a disposable directory, the packaged Windows GUI with its listener, DACL, activation-record and handoff checks, the Android emulator's full smoke plus two backup-only smokes - which is where the zero-listener contract, the navigation guard and both restore interruptions are exercised - and the navigation predicate, workspace and static IPC policy suites on Ubuntu and Windows. On `master` the same checks run from `.github/workflows/debian-build.yml` (the Linux GUI under X11 and under headless Weston, the installed package, and the tools' own tests), `windows-build.yml` (the packaged Windows smoke) and `android-build.yml` (both emulator smokes and the signed-release launch check).

**Limits.** No production KDC or identity provider, no Windows Active Directory
join, no physical Android device, and no independent review of delegated
credential handling. Hostile navigation is driven through a real packaged WebView
on Android only. Neither desktop engine offers a channel into a packaged release
build, and both were probed rather than assumed: WebKitGTK published no
inspectable page for `WEBKIT_INSPECTOR_SERVER`, and WebView2 never opened
`--remote-debugging-port`, because wry passes its own browser arguments and those
override `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`
([probe run 46356111870](https://github.com/unsubstantiation/SSHBoss/actions/runs/46356111870)).
Opening either channel would mean shipping an inspectable, devtools-enabled
WebView - trading the product's own boundary for a test - so on Linux and Windows
the guard rests on the layers above, plus packaged smokes showing that the bundled
document and its `blob:` downloads still work with the plugin registered. For the
same reason DOM-level rendering assertions run against the built page in jsdom and
in the packaged Android WebView, while the packaged desktop smokes interact
through the accessibility tree and the window system. Local-attacker isolation
(another process with the same user's rights) is out of scope of everything above.
