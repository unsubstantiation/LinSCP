# Backup portability and recovery boundaries

Keep backup passwords separately and test a restore before relying on a backup.
Full backups and encrypted key/session exports are different formats; there is
no automatic migration between backends.

## Full restore

* Desktop uses `SSHBOSSBKC1`, a password-authenticated container snapshot. Restore
  replaces the encrypted application container as one publication. The
  destination vault password remains in use. A failed durability barrier may
  leave publication uncertain: unlock and inspect the destination before retrying.
* Android and legacy file storage use `SSHBOSSBAK1`. Restore rewraps material for
  the destination vault and prepares an encrypted undo journal before changing
  files, including each newly created key target. Key files are created
  exclusively under the recovery gate, avoiding unjournaled staging files; a
  partial write is removed on recovery. On interruption, startup/unlock recovery
  must complete before exposing configuration. A damaged journal fails closed; do not delete it to bypass
  recovery. These full-backup formats are not interchangeable across backends.

Both reject wrong passwords and authenticated-data tampering. A full export
refuses saved sessions referring to external SSH keys, public keys, certificate
files or CA directories, or file-based/invalid public-key pins. Old backups
created before that check may still contain external paths and require repair.
Local working folders, commands and device-specific settings are not guaranteed
to exist or behave identically on the destination.

## Selective key/session import

The key/session interchange format is separate from full backup and can carry
supported external SSH and TLS material, including PEM files with OpenSSL hashed
CA-directory names, and convert file-based pins to hashes. Unsupported or
unreadable fields and size-limit violations are refused. Session key paths are
replaced with destination references; other local paths still need review.

Same-named sessions are skipped unless replacement is requested. Conflicting
shared transfer presets or SSH host keys are refused even when replacing a
session: replacement does not authorize changing shared trust or settings.
Resolve conflicts deliberately before retrying.

Desktop stages sessions, SSH/TLS material, host keys, presets and reconnect
changes in one authenticated container transaction, including protected-domain
snapshot checks. A publication error can still be uncertain; reopen and
inspect rather than assuming success or failure.

Android/legacy selective merge requires inactive transfers and disconnected remote
sessions. It journals the original configuration stores and reserves every new
SSH/TLS/public/label path before exclusive creation, including missing metadata
backfilled for an existing key. Existing material is not overwritten or claimed
as new. Partial writes stay owned by the journal; files are synced and the key
and configuration directories are flushed before session publication. Recovery
restores the original stores before removing reserved new material. Direct
legacy helper entry points also acquire the configuration lock and use this
journal; the service retains its exclusive-activity/quiescence gate.

This is an implemented contract. Master CI compiled and ran the journal and
service suites after the reservation landed (see
[selective-import-recovery-verification.md](selective-import-recovery-verification.md));
any further change to this path remains **uncompiled until it passes a run**. A failure removing or syncing the journal can leave the outcome
uncertain. Keep the backup and inspect sessions, host keys, presets and keys
after a failure or restart. This is not a single-file atomic transaction.
Advisory locking excludes cooperating writers, not external editors or older
binaries that ignore the lock. Collisions detected before reservation never
claim existing files; a collision after reservation aborts rather than retrying
with an unconditional write. Do not run uncoordinated writers during import.

When selective staging fails before any session publication attempt, cleanup
tries every tracked new material path. Removal failures are reported alongside
the original import error, with a count and bounded path details; missing paths
are harmless. A successful import or a publication attempt does not trigger
this early cleanup, since sessions may already refer to the material. The
transaction wrapper instead invokes journal recovery after a failed import.
The complete publication/barrier/process-death matrix remains acceptance work;
historical results below do not validate this newly integrated reservation path.

## Evidence and limits

* Linux host run [46334347784](https://github.com/unsubstantiation/SSHBoss/actions/runs/46334347784) passed service, engine and container-publication tests. A disposable loopback SFTP server accepted a generated private key after key/session export, import and restart in both directions between desktop container and legacy storage on Linux.
* Windows host run [46333569670](https://github.com/unsubstantiation/SSHBoss/actions/runs/46333569670) passed service, engine and container-publication tests, including legacy rollback/restart fixtures and desktop snapshot validation. One unrelated upload-cleanup fixture is Unix-only because it renames a directory containing an open file; other Windows cleanup-failure tests run.
* Run [46339159944](https://github.com/unsubstantiation/SSHBoss/actions/runs/46339159944) transferred disposable encrypted key/session backups between real Linux and Windows CI runners in **both directions**. Each destination rejected a wrong password and tampered file without changing its container, imported the backup, updated only the test server's ephemeral port, restarted, and used the restored private key to authenticate and list files on a disposable loopback SFTP server. This is real inter-OS authentication against a fixture, not a physical-device or third-party-server certification. The reproducible workflow is `.github/workflows/backup-portability.yml`; its test artifacts contain only an encrypted disposable backup and public key and expire after one day.
* Run [46343035451](https://github.com/unsubstantiation/SSHBoss/actions/runs/46343035451) additionally transferred full desktop backups between Linux and Windows in both directions, rejected wrong-password and tampered backups without changing the destination, restarted, and authenticated the restored key against the disposable loopback SFTP server. This remains a CI fixture rather than a third-party-server or physical-device result.
* The same run exercised packaged Android selective import and full restore with the app paused after observing both the undo journal and a newly published key, then force-stopped. Unlock recovery preserved the original sessions and vault key; full restore also removed new key files. A previous interruption exposed an unjournaled temporary-key orphan, addressed by exclusive creation of the journaled destination. The host publication regression passed on Linux and Windows in run [46344005320](https://github.com/unsubstantiation/SSHBoss/actions/runs/46344005320). These are process-death tests, not power-loss tests. Runs [46344005320](https://github.com/unsubstantiation/SSHBoss/actions/runs/46344005320) and [46358255208](https://github.com/unsubstantiation/SSHBoss/actions/runs/46358255208) reported that they never observed the full-restore interruption window, and the cause was the measurement rather than a restore that committed too fast: the harness started polling the device the moment it launched the import in the background, so one fixed poll budget also paid for the force-stop, the cold app start, the wait for the WebView socket, the vault unlock and the backup's own key derivation, and a loaded emulator spent it before the journal appeared. `tools/android_pause_during_restore.sh` now budgets for that restart, stops polling as soon as the journal has come and gone - a finished transaction, not a slow start - and names which of the three happened, so a red run can be understood without its log. `tools/tests/test_android_pause_during_restore.py` runs the same script against a stand-in data directory and process: it pauses only once a journal *and* a published key exist, a journal alone is not a window, a closed transaction is recognized in well under the budget, and the budget is asserted against the restart wait in the harness that starts it. Both transactions were then interrupted twice each on an emulator and every recovery assertion passed ([run 46368001482](https://github.com/unsubstantiation/SSHBoss/actions/runs/46368001482)). Fixing the budget exposed a second measurement bug in [run 46369934108](https://github.com/unsubstantiation/SSHBoss/actions/runs/46369934108): the watcher looked at the disk and only then looked the process up and stopped it, so a restore that committed inside that gap - three process spawns wide - was reported as an interrupted one, and the recovery phase was asked to recover a transaction that had already finished. The watcher now stops the application first, asks the kernel to confirm the stop, and reads the journal and the published key from a process that can no longer change them; a stop that turns out to be too early or too late is undone with `SIGCONT` and polling continues, and a `pidof` stub that removes the journal on the way to the process lookup makes that race a deterministic test. With both fixes in place the packaged Linux and Windows smokes, both policy suites and an Android run that interrupted each transaction twice all passed together ([run 46373659761](https://github.com/unsubstantiation/SSHBoss/actions/runs/46373659761)).
* The same run passed the packaged Android emulator's full smoke suite and its focused backup suite. The latter tests full restore and wrong-password/tamper refusal, a fresh Keystore-backed destination, selective import, restart and real loopback SFTP public-key authentication. It also force-stops the app after the selective-import journal appears, verifies the recovery gate and wrong-password refusal, and checks byte-for-byte original-session preservation after unlock. This is a real **process interruption**, not a device power-loss simulation. An earlier full-smoke run [46339008990](https://github.com/unsubstantiation/SSHBoss/actions/runs/46339008990) passed its backup phases but failed at the SAF picker when the emulator system stopped responding; the subsequent full run passed.

The host journal tests inject failure after session publication. The platform
publication test injects errors before and after container replacement; the
latter shows that an error can accompany a successfully published new snapshot.
These controlled failures do not prove every filesystem or power-loss behavior.
No physical Android device or real third-party server was tested.
