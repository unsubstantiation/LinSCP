<p align="center"><img src="logo/linscp-mark.png" alt="LinSCP logo" width="160" /></p>

# LinSCP

LinSCP is an experimental, noncommercial graphical file-transfer client for
Linux, Windows and Android. Its Tauri application uses an in-process Rust
service; there is no standalone browser/server build or separate CLI. The
**native GUI is not ready for production transfers**.

The Commander provides local and remote panes, saved sites, a transfer queue,
synchronization, editing and an SSH terminal. A multi-server monitor provides
Linux telemetry over SSH; see [monitor limitations](docs/server-monitor.md).
External RDP/VNC/SPICE launch and the built-in X2Go viewer are experimental;
real-server interoperability remains unverified.

## Transfer safety

- Transfers and directory operations have protocol-specific restrictions.
  Failed or cancelled operations can leave partial files, trees, temporary
  objects or duplicates; directory merges and cross-server moves are not
  transactional. Use trusted local destination directories.
- WebDAV/S3 verified download resume relies on server-enforced conditions.
  FTP/SFTP resume is refused unless explicitly approved as best-effort: neither
  protocol pins an atomic source snapshot. Upload resume and verified resume to
  Android granted folders are unsupported. See [resume safety](docs/transfer-resume-safety.md).
- FTP/FTPS uploads require an explicit rename-race warning: a competing target
  may be overwritten, and a temporary file can remain. Never use this mode when
  no-clobber guarantees are required. SFTP/FTP interrupted uploads are not
  blindly deleted by pathname. WebDAV/S3 conditional writes depend on server
  enforcement; an unchanged ETag is not necessarily a unique version.
- S3 conditional uploads are limited to 1 GiB. Interrupted multipart uploads
  may leave remote parts; configure an S3 lifecycle rule for abandoned uploads.

See [transfer details](docs/transfer-safety.md) for protocol and cleanup
boundaries, and the [final parity review](docs/final-parity-review.md) for test
scope and remaining gaps.

## Build the desktop application

Install Rust 1.89 or newer, Node.js 22 and npm. On Linux also install the
Tauri system dependencies (on Debian: `pkg-config libwebkit2gtk-4.1-dev
libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev`). On Windows, install
the MSVC build tools and WebView2 runtime.

From the repository root:

```sh
npm --prefix ui ci
npm --prefix ui run build
cargo build --release -p linscp-tauri --features native-shell
```

Run `target/release/linscp-gui` on Linux or
`target/release/linscp-gui.exe` on Windows. No installation is required: copy
the executable to a **writable, trusted directory** and open it. On Linux make
it executable (`chmod +x linscp-gui`) if needed. The frontend is embedded;
WebKitGTK on Linux or WebView2 on Windows is still required. A fresh launch
sets up `linscp.dat` beside the executable; keep it with the executable when
moving it, and back it up separately. A small lock file and temporary encrypted
files may also exist there. The application does not change that directory's
permissions. Do not use a directory writable by untrusted users or run as
administrator to bypass a permissions error. Some integration and temporary
operational files still use the normal user configuration directory.

Linux and Windows CI provide the individual portable executable as an artifact.

The binary also carries the file-manager integration, which is what its own
command line is for:

```sh
linscp-gui --install-shell-integration    # add "Upload with LinSCP" for this user
linscp-gui --shell-upload FILE...         # what that action runs; stages, then exits
linscp-gui --uninstall-shell-integration  # remove exactly what install wrote
linscp-gui --help
```

On Linux this writes a Dolphin service menu, a GNOME Files script and a Nemo
action into the XDG data directory; on Windows it writes an Explorer *Send To*
shortcut. A right-click stages the selection and returns immediately — nothing is
transferred — and the running window offers it for confirmation, or the next
launch does. A supported session URL opens for review, not an automatic
connection. See [Windows URL handlers](docs/windows-url-handlers.md).

Run `cargo test --workspace --all-targets` and `npm --prefix ui test` for the
Rust and frontend tests. CMake and `source/linux/Makefile` are convenience
wrappers around the same build and install the one application.
Make and CMake default to the user's `~/.local` prefix. Their installed
`bin` directory must be writable and trusted because it is the executable's
application directory. Explicit prefixes and `DESTDIR` can still be used for
staging, but system-owned locations such as `/usr/bin` are not supported for
normal vault use; do not install there expecting a working vault. Use the
portable executable in a writable folder instead. See [Debian notes](docs/debian.md).

The version shown in the app is the date of the build, not a release
counter; see [docs/versioning.md](docs/versioning.md).

## Android

The experimental Android target uses the Tauri WebView and Rust backend. See
[docs/android.md](docs/android.md) for the signed release APK's build and signing
instructions and important limitations, including app-private storage defaults and
non-durable foreground-service transfers.

## Continuous integration

The workflows in `.github/workflows/` run on pushes to `master` (not when
creating or updating pull requests) and can also be started by hand from the
Actions tab ("Run workflow") or with, for example,
`gh workflow run "Android build" --ref <branch>`. GitHub only offers manual
dispatch when the default-branch workflow declares `workflow_dispatch`.

On `master`, the Debian, Windows and Android jobs build, test, smoke-test and
upload uncompressed build artifacts for the manual release process; no GitHub
Release is created by these workflows. The `master` Android build runs in the
`android-release` environment using the release keystore to sign, verify and
launch-check the release APK; manual Android runs on non-`master` branches run
the unsigned debug build and emulator smoke check without release secrets.

## Historical material

Older parity reports, scripts and live-test harnesses in `docs/` and `source/`
may describe the retired CLI and browser-server architecture. They are not
current build or usage instructions, and CLI-dependent harnesses cannot be run
against the native application.
