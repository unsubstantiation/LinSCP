# Backup portability and recovery boundaries

Keep backup passwords separately and test a restore before relying on a backup.
Full backups and encrypted key/session exports are different formats; there is
no automatic migration between backends.

## Full restore

* Desktop uses `LSCPBKC1`, a password-authenticated container snapshot. Restore
  replaces the encrypted application container as one publication. The
  destination vault password remains in use. A failed durability barrier may
  leave publication uncertain: unlock and inspect the destination before retrying.
* Android and legacy file storage use `LSCPBAK1`. Restore rewraps material for
  the destination vault and prepares an encrypted undo journal before changing
  files. On interruption, startup/unlock recovery must complete before exposing
  configuration. A damaged journal fails closed; do not delete it to bypass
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
sessions. It journals the original configuration stores before writing sessions,
host keys, presets and reconnect intentions separately. A failed write rolls
those stores back; an interrupted merge uses the same unlock-time recovery gate
as full restore. The journal does **not** track newly staged key material or
metadata: interruption or failure after a session write can leave orphaned keys
or added metadata. A failure removing or syncing the journal can also leave the
outcome uncertain. Keep the backup and inspect sessions, host keys, presets and
keys after a failure or restart. This is not a single-file atomic transaction.

## Evidence and limits

Desktop and legacy automated tests use fixtures to exercise validation,
conflicts and recovery; fixtures alone do not demonstrate SSH authentication.
The Android emulator smoke script includes full restore and real SFTP public-key
authentication after key/session import and restart when run. Neither fixtures
nor emulator scripts establish physical-device or inter-OS interoperability;
no new physical-device or cross-OS authentication run is claimed here. Server,
filesystem and power-loss behavior may differ from injected failures.
