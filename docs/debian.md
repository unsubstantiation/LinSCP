# SSHBoss on Debian

**The native application is experimental and not ready for production transfers.**
See [transfer safety](transfer-safety.md).

The supported desktop distribution is the portable `sshboss-gui` executable.
Install its WebKitGTK and other runtime dependencies, copy it to a writable,
trusted directory, make it executable if necessary, and open it directly. The
vault `sshboss.dat` is created next to that executable on setup. Move the vault
with the executable and keep a separate backup; the directory must not be
writable by untrusted users. No installer or root privileges are required.
See the [README](../readme.md#build-the-desktop-application).

Make and CMake offer optional per-user installation under `~/.local` by default.
Their executable directory must remain writable and trusted. The existing Debian
packaging recipe is retained for build and lifecycle testing, but its system-wide
`/usr/bin` installation cannot create the adjacent vault as an ordinary user.
**It is not a supported runnable installation and is not published as a release
artifact.** Do not run it as root or change system-directory permissions; use a
portable copy instead. CI uploads the portable Linux executable separately.

The file-manager actions are optional per-user integration and do not transfer
files without confirmation. The CI headless Weston smoke observes a configured
and committed toplevel, not interactive rendering; package upgrade testing uses
a synthetic same-payload version, not a historical release.
