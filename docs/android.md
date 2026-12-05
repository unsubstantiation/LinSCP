# Experimental Android APK

The Android target builds the same Tauri WebView and Rust `CommanderService` as
the desktop application. The APK CI publishes is an **experimental build signed
with the project's release key**: it installs, updates and can be sideloaded like
any other APK, but it is not a production or Play Store release (no AAB, no
upload). Android support is incomplete:

- The generated Android host hides the system navigation bar in transient-swipe
  immersive mode (`WindowInsetsCompat.Type.navigationBars()` with
  `BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE`) while the app is active, registers
  the Storage Access Framework picker,
  persists the returned tree grants, and routes `content://` list/stat/read/write/
  create/rename/delete operations through the local filesystem. It also accepts
  `ACTION_SEND` and `ACTION_SEND_MULTIPLE`, stages received content URIs in the
  app-private cache, and presents them through the existing upload-offer flow.
  Shared files are not written to public Downloads; uninstalling the app removes
  app-private files and configuration.
- An Android foreground service displays an ongoing transfer notification while
  queued work is active, so the Rust process can continue when the activity is
  backgrounded. Android can still stop work after a force-stop, device shutdown,
  or other process termination; this is not a durable job queue. When the native
  Android Keystore bridge is registered, `PasswordVault` double-wraps the
  Argon2id-sealed master-key envelope inside an `AndroidKeyStore` AES-256-GCM
  Android Keystore key (`SSHBOSSKST1`), transparently upgrading existing `SSHBOSSVLT1`
  vault envelopes when unlocked. Optional biometric unlock is available on
  supported devices; see [biometric vault unlock](android-biometric-unlock.md).
  Hardware-backed protection depends on the device and configuration.
- One `hostCapabilities()` description drives host-dependent controls. SAF,
  incoming share intents, foreground transfers, and external viewer intents are
  reported for the registered native Android build; a browser running on Android
  does not inherit those native capabilities. Android can hand direct or
  SSH-tunneled RDP, VNC, and SPICE targets to installed viewer apps (tunneling
  binds an ephemeral `127.0.0.1` loopback forwarder over either an open SSH tab
  or the site's standalone SSH jump-tunnel settings). X2Go/X11 external Android
  intents are not supported (X2Go uses the built-in experimental KDrive viewer).
  Debian/Windows use native desktop viewers and OS file-drop events; Android
  uses document grants and share intents instead. Emulator tests use explicit
  intents; real share-sheet selection and other providers remain unverified. `hostDifferenceReason()`
  explains unavailable integrations. `sshboss-gui --install-shell-integration` is
  one of those differences: it writes per-user file-manager menus into an XDG
  data directory, which Android has neither of, so the command refuses by name
  ("available on Linux and Windows only") rather than creating directories
  inside the sandbox. The receiving half is shared: a Share Sheet selection and
  a desktop `--shell-upload` end up in the same pending manifest, offered by the
  same confirmation dialog.
- **Files → Share files…** offers selected app-storage, granted-folder or
  remote files to Android's chooser. Up to 32 regular files and 512 MiB in total
  are copied to private cache; remote files must finish downloading before the
  chooser opens. While remote files are staging, the UI displays live file/byte
  progress (`/api/android/share/status`) and supports cooperative cancellation
  (`/api/android/share/cancel`), discarding incomplete batches before any
  chooser opens. The recipient gets read-only content-URI grants, not raw paths.
  Copies remain after the chooser closes and are removed best-effort at a later
  app launch or share after 24 hours; Android may evict them earlier, and the
  receiving app may retain its own copy. Failed or cancelled preparation is
  cleaned up best-effort, and the operation remains separate from the transfer
  queue. A remote file can change during download; checking its size does not
  establish a snapshot. This integration still requires end-to-end verification
  on a live device with external receiving apps.
- Remote transfer restrictions and cleanup caveats in the main README still
  apply. The shared GUI actions listed in the native feature audit are routed
  through the service, but some remain protocol-limited or lack Android
  end-to-end coverage; see that audit before relying on them.
- The published APK is a **release** build: R8-minified, not debuggable, and
  signed with the release keystore (see [Signing](#signing)). A debug build -
  still signed with the development key - is used only by CI, where the
  emulator smoke test needs the WebView DevTools endpoint that a release build
  deliberately does not expose.

## Application ID and install directory

The app is installed as **`com.fairuniversal.sshboss`**, defined once in
`crates/sshboss-tauri/tauri.conf.json` (`identifier`). Tauri renders that into the
Gradle `applicationId` of the generated project
(`namespace`/`applicationId = "<identifier>"`, no `applicationIdSuffix` unless
`bundle.android.debugApplicationIdSuffix` is configured — this repository does
not configure it) and into the `MainActivity` package directory. Android then
places the installed app in the sandbox named after that `applicationId`:

```
/data/user/0/com.fairuniversal.sshboss         Activity.dataDir (`/data/data/...` is the same dir)
/data/user/0/com.fairuniversal.sshboss/config  sshboss_platform::default_config_dir()
/data/user/0/com.fairuniversal.sshboss/cache   TMPDIR (Activity.cacheDir)
```

Tauri's `app_data_dir()` on Android is `Activity.dataDir` itself, not a
`files/config` subdirectory: `PathPlugin.getDataDir()` resolves
`activity.dataDir`, and `app.path().app_data_dir()` in
`crates/sshboss-tauri/src/lib.rs` is what the shell exports as
`SSHBOSS_ANDROID_FILES_DIR`. The `App Storage` local root the page shows and the
`config_root()` the service loads preferences and sessions from are therefore
both inside the folder named after the application ID, with no `app >
appDirectoriesOverride` in the configuration pointing anywhere else.

The emulator harness proves this on the device rather than assuming it. After
the WebView smoke test writes a marker file through the Rust service,
`tools/android_emulator_smoke.sh` asks the system package manager for the
installed package, enters that package's sandbox (`adb shell run-as`), checks
the sandbox is `/data/user/0/com.fairuniversal.sshboss`, and looks for the marker
there. A build installed under another name, or reading another package's
storage, fails the run; nothing in that check comes from this repository's own
configuration.

Two consequences of a rename are worth stating: the new package installs
*beside* an older build rather than updating it, and an older build's
app-private settings and stored sessions live under `/data/user/0/io.sshboss.commander`,
so they are not carried over — re-import or re-enter the sites you need, then
uninstall the old app. A generated `gen/android` project from before the rename
must be regenerated (`tauri android init`) or the build stops with the mismatch
rather than shipping the old name.

## Signing

Tauri's Android template configures no signing at all, so `tauri android build`
without `--debug` writes `app-release-unsigned.apk`: an APK no device installs
and whose bytes anything can replace. `tools/android_release_signing.py` fills
that gap. It decodes the keystore from the environment, refuses bytes that are
not a keystore, a keystore the password does not open, or an alias that is not a
private key, and writes the two files Gradle needs into the generated (ignored)
project:

```
crates/sshboss-tauri/gen/android/sshboss-release.jks       the keystore, mode 0600
crates/sshboss-tauri/gen/android/app/keystore.properties  storeFile, storePassword, keyAlias, keyPassword
```

It also patches `signingConfigs { create("release") { … } }` and
`signingConfig = signingConfigs.getByName("release")` into
`app/build.gradle.kts`. The patch is anchored on the template it expects, so a
Tauri template that moves fails the build instead of quietly producing an
unsigned release. The debug build type keeps the development key.

| Environment variable | Meaning |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | required; base64 of the `.jks`/`.keystore` file itself |
| `ANDROID_KEYSTORE_PASSWORD` | required; the keystore password |
| `ANDROID_KEY_ALIAS` | optional; when unset, the single private-key entry is used |
| `ANDROID_KEY_PASSWORD` | optional; defaults to the store password |

GitHub Actions keeps the first two as secrets of the **`android-release`**
environment, which the build job names (`environment: android-release`) so that
no other run can reach the key that signs the app users install. An empty
secret fails the signing step before the build starts.

A maintainer creates the keystore once, outside the repository, and pastes its
base64 into the environment secret:

```sh
keytool -genkeypair -v -keystore sshboss-release.jks -alias sshboss \
  -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=SSHBoss, O=Fair Universal"
base64 -w0 sshboss-release.jks        # ANDROID_KEYSTORE_BASE64
```

That file and its password are the only things that can sign an update an
existing installation accepts: lose them and the next APK is, to Android, a
different app whose users have to uninstall first. Back them up, and keep them
out of the repository - `.gitignore` refuses `*.jks`, `*.keystore`, `*.p12`,
`*.pfx` and `keystore.properties`, and the generated `gen/android` project they
are written into is ignored as a whole.

`tools/verify_android_apk.py --build-type release` then checks the output
against the keystore rather than trusting the build that produced it: the
package is the configured application ID, each requested ABI carries an
`index.html`-embedding `libsshboss_tauri.so`, the APK is **not**
`application-debuggable`, `apksigner` accepts it under the v2 scheme, and the
signing certificate's SHA-256 digest is the one `keytool` reports for the
configured alias. An APK signed with the debug key, or with any other key, fails
the run.

## Build

Install Node.js 22, Rust stable, Java 17, Android SDK platform 36/build-tools
36.0.0, and the Android NDK. Set `ANDROID_HOME` and `NDK_HOME` to the SDK and
NDK directories. From the repository root:

```sh
rustup target add aarch64-linux-android x86_64-linux-android
npm ci --prefix ui
npm run build --prefix ui
cd crates/sshboss-tauri
npm run tauri -- android init --ci --skip-targets-install
cd ../..
python3 tools/prepare_android_project.py
python3 tools/android_release_signing.py     # reads the signing environment above
cd crates/sshboss-tauri
npm run tauri -- android build --ci --apk true --aab false --target aarch64 x86_64 --features native-shell
cd ../..
python3 tools/verify_android_apk.py --build-type release
```

The Android Gradle project under `gen/android` is generated and ignored; the
pinned Tauri CLI version is in `ui/package-lock.json`. The preparation script
turns off Android backup so the app-private session key and settings are not
silently included in Android backups. Generate a fresh project when changing
Tauri CLI versions. The signed APK is the `universal` flavor Tauri's Gradle
plugin defines for the requested ABIs:
`gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk`.

Adding `--debug` to the build command instead produces the debuggable APK the
emulator smoke test runs against, signed with the development key:

```sh
npm run tauri -- android build --ci --debug --apk true --aab false --target aarch64 x86_64 --features native-shell
```

The Android GitHub Actions workflow runs on every push to `master` - and by
hand, from the Actions tab or `gh workflow run "Android build" --ref <branch>`,
which is how a branch is built before it is merged - and builds, verifies and
uploads `android-artifacts/sshboss-android-release.apk` directly as an
unarchived artifact named `sshboss-android-release.apk`, and creates no release;
releases are managed by hand. It then builds an x86-64 debug APK, exercises
the WebView, Rust IPC and WebDAV transfers on an emulator through the debug
build's DevTools endpoint, and finally installs the release APK itself with
`tools/android_release_launch_check.sh`, which proves it starts, keeps running,
is not debuggable and installs under the configured application ID - and that
the running release exposes no `webview_devtools_remote` inspection socket and
owns no listening TCP socket, loopback or routable, while it is idle. It does
not create an AAB.

A third job, `user-build`, runs that same check on a different image and rebuilds
nothing. Every verdict above comes from a `google_apis` emulator, whose
`ro.debuggable` is 1, and on such an image a process that hosts a WebView is
given a DevTools socket whether its own code asked for one or not - which is why
the check reports a foreign row instead of charging it to the build.
`user-build` boots a `google_apis_playstore` image, where `ro.debuggable` is 0,
downloads the APK the signed job uploaded (named for the file itself, because
`archive: false` makes the file's name the artifact's) and drives it through
`tools/android_release_launch_check.sh`, reporting the APK's digest first so the
verdict is tied to that build rather than to a second one that could differ. It
needs no secrets and no `environment`, because it signs nothing, and it leaves
the signed job's image alone: the WebView, Rust IPC, WebDAV and backup suites'
evidence comes from that one.

### What a granted folder is not

A Storage Access Framework tree is not a directory, and the difference is not
cosmetic. `crates/sshboss-platform/src/android.rs` states the contract the Kotlin
adapter implements, and every caller has to hold it because none of it can be
repaired in Rust:

* **Document ids belong to the provider.** Shared storage happens to use the
  path as the id (`primary:Download/report.pdf`), so a URI leaf looks like a file
  name. Drive and most third-party providers hand out an opaque token instead.
  The adapter resolves a name against the provider's own child listing before it
  builds a URI - parent by parent, so a descendant's id cannot be used to jump
  the pane boundary - and what a create returns is the application's own
  parent-relative URI, so a caller must never compare it with the provider's.
  Messages name the document with `saf_display_name`, which prefers the name the
  provider reported and falls back to the decoded URI leaf, so a refusal quotes
  neither an opaque id nor a percent-escaped segment.
* **A display name is not a key.** Two children may share one, and then the name
  addresses only the first while the second is reachable by nothing a listing
  reports; `createDocument` may also store the bytes under a different name when
  the requested one was taken concurrently, and still report the name it was
  asked for. Nothing here is exactly once, and on the streamed path every chunk
  append resolves that name afresh, so the bytes can land in the other writer's
  document.
* **Publication is not atomic.** Opening a granted document for writing
  truncates it, so there is no point at which a reader sees either the old
  document or the new one and nothing in between. Callers that can choose the
  order read the source first; that narrows the window to the write itself and
  cannot close it.
* **Access can be withdrawn at any moment.** A revoked grant has to fail every
  call. Answering with an empty listing or a zero size instead would tell a
  mirror synchronization that the user emptied the folder, and it would delete
  the other side to match.
* **Metadata is optional.** No size, an mtime of `0`, and no permissions, owner,
  group or date string are all answers a provider may give, and they stay absent
  rather than being invented for a properties row or a comparison.

Two in-memory providers carry this into the host suites: one in
`crates/sshboss-platform` with opaque ids, two grants, revocation, a document
that is listed and then refused, a size that disagrees with its bytes, duplicate
display names and a concurrent creator, and one in `crates/sshboss-service` that
resolves a name against its listing the way the adapter does. They are a model
of the contract above, not a provider - no third-party `DocumentsProvider` and
no physical device has been run against either.

### A granted folder, on a real device

The emulator run above proves the app reaches its own private storage through
Rust, and it grants a folder on the emulator's external-storage provider through
DocumentsUI (`tools/android_select_saf_folder.py`) to drive the
`platform.android-saf-*` scenarios. What it cannot say is whether another
provider behaves the same way, and the emulator's provider is the one case where
a document id happens to spell the path - the shapes a third-party provider
takes are covered by the two host fixtures above and by nothing else.

`tools/android_saf_smoke.sh` closes that gap on hardware you own by starting
from a grant that already exists. It runs on any device or emulator with the app
installed and a folder already granted, which makes the provider real - whatever
provider that device's picker handed over - and the run reproducible:
the same device and the same permission produce the same result every time.

```sh
adb devices                                    # one device, unlocked, trusted
adb shell mkdir -p /sdcard/Documents/sshboss-saf
adb push some-file.txt /sdcard/Documents/sshboss-saf/
# launch the app, add that folder with the local-root switcher's system picker
python3 tools/run_cargo_ci.py bash tools/android_saf_smoke.sh
```

The suite reads the granted tree back from the service rather than being told a
URI, so a misspelt or stale URI cannot pass, and it asserts that the root the
service enumerates is the one the picker granted. It then opens a local tab on
that folder and drives the same routes the page uses - list, mkdir, save, read
back, the stale-mtime refusal, delete - which is what the four
`platform.android-saf-*` rows describe.

Three properties make it safe to run against a phone with your own files on it:
it creates one folder named `sshboss-saf-<timestamp>` and keeps every write
inside it; a device with no grant is a skip rather than a failure, because
nobody granting a folder is a fact about the device and not a defect in the
build; and it never clicks the picker, so it cannot wander into a folder you did
not choose.

`tools/tests/test_android_saf_smoke.py` keeps it honest without a device. It
checks that every route the harness calls is a real service route, that no write
escapes the run folder, and that the ledger rows it claims to evidence still
carry the provider gap - so upgrading a row without updating the suite fails.

## What a share is not

Sharing is the other Android hand-off, and it is weaker than the granted folder
in one way that matters: an outgoing share hands another app read-only
`content://` grants to a private batch and returns when the chooser opened. That
is the whole of the promise.

* **A share is a grant, not a delivery.** `open_export` returns once the chooser
  is on screen; the receiving app reads the batch's URIs afterwards, at its own
  pace, in its own process. Nothing in SSHBoss learns whether it read anything,
  so a multi-file share (`ACTION_SEND_MULTIPLE`) that a receiver abandoned after
  two files cannot be told from one it completed. The page can say the chooser
  opened. It cannot say the files arrived, and no test can make it able to.
* **The batch outlives the call on purpose.** Deleting it when the chooser
  closes would take the bytes away from a receiver that has not read them yet,
  so a successful share retains the batch and cleans it up best-effort at a
  later launch or share. A batch is discarded immediately only when a step
  failed - the private directory is created before anything is staged, so a
  refusal leaves nothing behind that a receiver could half-read. That rule is
  `share_export::ExportBatch`, which every host compiles and the host suites
  test: the batch is discarded on drop unless opening succeeded, so an early
  return between the two - a remote download the user cancelled - cannot leak
  it, and the Android-only command no longer has to order its statements
  correctly to keep that promise. A batch path is also never taken from the
  WebView: the adapter refuses one that is not among its own active batches
  inside the export root.
* **Staging an incoming share is best-effort.** The adapter copies shared
  documents on a background thread; a failure logs and toasts "Cannot import
  shared files" and never reaches the Rust side at all, so the app cannot report
  a share it did not receive. It also does not leave that share behind: a failed
  staging call deletes every batch it created. What the sweep - which removes
  batches older than three days that no pending record names - cleans up is a
  share that was staged and never acknowledged, because the process died before
  publication.
* **Acknowledgement follows publication.** `GET /api/shell/pending` publishes
  each staged path into a manifest and acknowledges that path only after the
  publication succeeded, so a blocked manifest answers 500 and the next poll
  retries the same paths instead of forgetting them. The reverse order would
  drop a shared file the user was never offered.
* **Two caps, and only one of them trusts the server.** A remote share refuses a
  declared total over 512 MiB before it starts, and then writes through
  `share_export::LimitedWriter`, which enforces the same limit on the bytes
  actually written - server metadata is not a trustworthy limit, and a lying or
  changing server must not fill the device while a share is prepared.

What no test covers: the command that drives a batch is
`#[cfg(target_os = "android")]`, so no host compiles the sequence it runs -
`ExportBatch` is host-compiled and its lifetime rule is tested, but the one
caller that holds a batch is not - and no fixture models the `FileProvider`
contract, so what a provider does with the grants it was handed is untested;
`ACTION_SEND_MULTIPLE` and the share-sheet resolver are never exercised, because
the emulator smoke sends one explicit `SEND` intent; and no physical device with
a third-party receiving app has been run. The `platform.android-share` row
records the same gap.
