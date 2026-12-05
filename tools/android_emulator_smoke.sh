#!/usr/bin/env bash
set -euo pipefail
log=$(mktemp)
ssh_log=$(mktemp)
smoke_log=$(mktemp)
ssh_root=$(mktemp -d)
ssh_key_dir=$(mktemp -d)
ssh_server=''
import_pid=''
cleanup() {
  # A forward is a mapping adbd keeps, not a process this script owns: it survives
  # the script, the step and the app, so the next job on this runner inherits
  # tcp:9222 pointing at a pid that is gone. That is how a socket check can find
  # a listener nobody in this run started, and this script forwards twice (once
  # per restart_and_run) without ever removing either.
  adb forward --remove tcp:9222 >/dev/null 2>&1 || true
  [[ -z "$import_pid" ]] || pkill -P "$import_pid" 2>/dev/null || true
  kill "$server" ${ssh_server:+"$ssh_server"} ${import_pid:+"$import_pid"} 2>/dev/null || true
  rm -f "${oversize_download_fixture:-}" "$log" "$ssh_log" "$smoke_log" "$smoke_log.import" "${app_root_file:-}" "${key_file:-}" "${sessions_file:-}" "${tampered:-}" "${observed:-}" "${portable_file:-}" "${source_key:-}" "${source_ssh_key:-}"
  rm -rf -- "$ssh_root" "$ssh_key_dir"
}
SSHBOSS_TEST_PORT=0 SSHBOSS_TEST_DROP_DELETE=/android-partial/b.txt python3 source/linux/tests/TestDavServer.py >"$log" 2>&1 &
server=$!
trap cleanup EXIT
for _ in $(seq 1 60); do
  grep -q '^READY ' "$log" && break
  kill -0 "$server" || { cat "$log"; exit 1; }
  sleep 1
done
port=$(sed -n 's/^READY //p' "$log" | head -n 1)
test -n "$port"
# A disposable key is authorized only by the throwaway fixture. The private
# key remains outside its SFTP root and is supplied to the test process in
# memory; no production key or account is used.
ssh-keygen -q -t ed25519 -N '' -f "$ssh_key_dir/backup-fixture"
mkdir -p "$ssh_root/.ssh"
cp "$ssh_key_dir/backup-fixture.pub" "$ssh_root/.ssh/authorized_keys"
SSHBOSS_ANDROID_SSH_KEY_B64=$(base64 -w0 "$ssh_key_dir/backup-fixture")
export SSHBOSS_ANDROID_SSH_KEY_B64
# A throwaway SSH fixture makes the Android agent refusal traverse the real
# handshake, host-key challenge and authentication path inside the APK.
SSHBOSS_TEST_PORT=0 SSHBOSS_TEST_ROOT="$ssh_root" python3 source/linux/tests/TestSftpServer.py >"$ssh_log" 2>&1 &
ssh_server=$!
for _ in $(seq 1 60); do
  grep -q '^READY ' "$ssh_log" && break
  kill -0 "$ssh_server" || { cat "$ssh_log"; exit 1; }
  sleep 1
done
SSHBOSS_ANDROID_SSH_PORT=$(sed -n 's/^READY //p' "$ssh_log" | head -n 1)
test -n "$SSHBOSS_ANDROID_SSH_PORT"
export SSHBOSS_ANDROID_SSH_PORT
adb reverse "tcp:$SSHBOSS_ANDROID_SSH_PORT" "tcp:$SSHBOSS_ANDROID_SSH_PORT"
# The package is the one the configuration names, read rather than repeated:
# a rename that reaches only some of these places would leave the harness
# driving an app that is not installed.
application=$(python3 tools/android_application_id.py)
adb reverse "tcp:$port" "tcp:$port"
# Each attempt starts without the previous one's state. `adb install -r` keeps
# app data, and with it the persisted SAF grants this suite makes later - so a
# retry would begin with a folder granted and the first phase's "nothing is
# granted yet" precondition would be false for a reason that has nothing to do
# with the build. Run 47524417661 failed its retry exactly that way.
adb uninstall "$application" >/dev/null 2>&1 || true
adb install -r android-artifacts/sshboss-android-debug.apk
# The shared folder exists outside the app sandbox, but the app has not been
# granted its tree URI. Never depend on this fixture on a physical device.
adb shell mkdir -p /sdcard/Documents/SSHBoss-Ungranted-Smoke
adb shell sh -c "'printf saf-original > /sdcard/Documents/SSHBoss-Ungranted-Smoke/marker.txt'"
# Avoid an interactive Android 13+ notification permission prompt in the
# emulator smoke run; production installs still request it on the first queue.
adb shell pm grant "$application" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
adb shell am start -n "$application/.MainActivity"
for _ in $(seq 1 90); do
  pid=$(adb shell pidof "$application" | tr -d '\r' || true)
  if [[ -n "$pid" ]] && adb shell cat /proc/net/unix | grep -q "webview_devtools_remote_${pid}"; then break; fi
  sleep 1
done
if [[ -z "${pid:-}" ]]; then adb logcat -d -t 500; exit 1; fi
adb forward tcp:9222 "localabstract:webview_devtools_remote_${pid}"
# The desktop app listens on exactly one authenticated loopback port. This app has
# no such socket - its IPC is the in-process bridge - so it must listen on
# nothing at all: a listener on a phone is a listener on every network it joins.
# The reversed fixture port is passed as the control: adbd owns it, so the check
# fails if it cannot see a listener that has to be there.
python3 tools/check_android_listeners.py "$application" --foreign-listener "$port"
app_root_file=$(mktemp)
# Restart actually destroys the app process and its in-memory vault key.
restart_and_run() {
  local phase=$1
  adb shell am force-stop "$application"
  adb shell am start -n "$application/.MainActivity"
  for _ in $(seq 1 90); do
    pid=$(adb shell pidof "$application" | tr -d '\r' || true)
    if [[ -n "$pid" ]] && adb shell cat /proc/net/unix | grep -q "webview_devtools_remote_${pid}"; then break; fi
    sleep 1
  done
  if [[ -z "${pid:-}" ]]; then adb logcat -d -t 500; exit 1; fi
  adb forward tcp:9222 "localabstract:webview_devtools_remote_${pid}"
  if ! node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" "$phase" "${portable_file:-}" >"$smoke_log" 2>&1; then
    adb logcat -d --pid="$pid" -t 200 || true
    echo "Android smoke phase $phase failed:" >&2
    cat "$smoke_log" >&2
    exit 1
  fi
  cat "$smoke_log"
}
exercise_biometrics() {
  python3 tools/android_enroll_emulator_fingerprint.py
  restart_and_run bio-enroll-start
  python3 tools/android_confirm_emulator_biometric.py 1
  if ! node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" bio-enroll-finish; then
    adb logcat -d -s SSHBossBiometric:W || true
    exit 1
  fi
  restart_and_run bio-unlock-start
  python3 tools/android_confirm_emulator_biometric.py 2
  node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" bio-wrong-check
  python3 tools/android_confirm_emulator_biometric.py 1
  if ! node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" bio-unlock-finish; then
    adb logcat -d -s SSHBossBiometric:W || true
    exit 1
  fi
  # Re-enroll the application credential, then add another device fingerprint.
  restart_and_run bio-enroll-start
  python3 tools/android_confirm_emulator_biometric.py 1
  node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" bio-enroll-finish
  python3 tools/android_enroll_emulator_fingerprint.py --additional
  restart_and_run bio-invalidated
}
# Run the backup path independently of the broader UI/provider smoke. The
# app and SSH server are disposable; this still uses the packaged APK, a real
# process restart, Android Keystore and loopback public-key authentication.
if [[ ${SSHBOSS_BACKUP_ONLY:-0} == 1 ]]; then
  node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" backup-setup
  restart_and_run backup-restore
  portable_file=$(mktemp)
  restart_and_run portable-export
  adb shell am force-stop "$application"
  [[ $(adb shell pm clear "$application" | tr -d '\r') == Success ]]
  adb shell pm grant "$application" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
  restart_and_run portable-setup
  restart_and_run portable-import
  restart_and_run portable-reopen
  # Start a substantial selective merge, observe its actual durable journal,
  # then force-stop the APK while it is active. This tests process interruption,
  # not power-loss guarantees. The fixture is never printed to CI logs.
  restart_and_run interruption-export
  sessions_file=$(mktemp)
  key_file=$(mktemp)
  observed=$(mktemp)
  interrupt_and_recover() {
    local phase=$1
    adb shell am force-stop "$application"
    [[ $(adb shell pm clear "$application" | tr -d '\r') == Success ]]
    adb shell pm grant "$application" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
    restart_and_run backup-setup
    adb exec-out run-as "$application" cat config/sessions.ini > "$sessions_file"
    adb exec-out run-as "$application" cat config/sessions.key > "$key_file"
    restart_and_run "$phase" >"$smoke_log.import" 2>&1 &
    import_pid=$!
    # The watcher stops the application and then looks, from inside the device
    # where the app's own UID may stop it; its output says whether the
    # transaction was held open, committed first, came and went, or never
    # appeared, and that reason is reported rather than swallowed. Its budget is
    # wall-clock and covers the restart above three times over, but it exits as
    # soon as it can name a reason, so a phase whose restore simply completed
    # does not spend the whole of it finding that out.
    watch_result=$(adb shell run-as "$application" sh -s -- "$application" \
      < tools/android_pause_during_restore.sh 2>&1 | tr -d '\r') || true
    echo "$watch_result"
    # A run's annotations survive without its log, which is where this line
    # would otherwise only be visible.
    echo "::notice title=Android interruption watcher::$phase ${watch_result//$'\n'/ }"
    if [[ "$watch_result" != *WATCHER_PAUSED* ]]; then
      wait "$import_pid" || true
      echo "Did not pause an active $phase after journal and key publication:" \
        "${watch_result:-the watcher reported nothing}" >&2
      cat "$smoke_log.import" >&2
      exit 1
    fi
    adb shell am force-stop "$application"
    pkill -P "$import_pid" 2>/dev/null || true
    kill "$import_pid" 2>/dev/null || true
    wait "$import_pid" 2>/dev/null || true
    import_pid=''
    rm -f "$smoke_log.import"
    restart_and_run interruption-recover
    if adb shell run-as "$application" test -e config/.full-restore-journal; then
      echo "Interrupted $phase left a recovery journal" >&2; exit 1
    fi
    adb exec-out run-as "$application" cat config/sessions.ini > "$observed"
    cmp "$sessions_file" "$observed" || { echo "Interrupted $phase changed original sessions" >&2; exit 1; }
    adb exec-out run-as "$application" cat config/sessions.key > "$observed"
    cmp "$key_file" "$observed" || { echo "Interrupted $phase changed the vault key" >&2; exit 1; }
    # This fixture starts with no vault material. Both full restore and
    # selective merge must remove their newly reserved material on recovery.
    if adb shell run-as "$application" test -d config/keys; then
      if adb exec-out run-as "$application" find config/keys -type f | tr -d '\r' | grep -q .; then
        echo "Interrupted $phase left newly created keys" >&2; exit 1
      fi
    fi
    restart_and_run reopen-vault
  }
  interrupt_and_recover interruption-import
  interrupt_and_recover full-interruption-import
  exit 0
fi
# A focused disposable-emulator run avoids unrelated provider/UI fixtures.
if [[ ${SSHBOSS_BIOMETRIC_ONLY:-0} == 1 ]]; then
  node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" bio-setup
  exercise_biometrics
  exit 0
fi
if ! node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" >"$smoke_log" 2>&1; then
  adb logcat -d --pid="$pid" -t 200 || true
  echo "Android initial smoke failed:" >&2
  cat "$smoke_log" >&2
  exit 1
fi
cat "$smoke_log"
# Again after the transfers, tabs and vault work: an idle app that opened a
# listener while it worked would have left it open.
python3 tools/check_android_listeners.py "$application" --foreign-listener "$port"
if [[ $(adb shell cat /sdcard/Documents/SSHBoss-Ungranted-Smoke/marker.txt | tr -d '\r') != saf-original ]]; then
  echo "Ungranted SAF write changed the shared-storage marker" >&2; exit 1
fi
# The smoke test proves the app reads and writes the storage it calls its own,
# but it can only see the path string the Rust side reported. Ask the device
# which directory actually belongs to the running package: the package list and
# the app sandbox come from the system package manager, not from anything this
# repository built. A build whose install directory did not carry the configured
# name - a stale `gen/android`, a debug `applicationIdSuffix`, a launcher of a
# different app - fails here instead of silently installing beside the real app.
if ! adb shell cmd package list packages --user 0 | tr -d '\r' \
    | sed -n 's/^package:\(.*\)$/\1/p' | grep -Fx "$application" >/dev/null; then
  echo "The installed app is not $application; the APK was built under another application ID" >&2
  adb shell cmd package list packages --user 0 | tr -d '\r' | grep -i sshboss >&2 || true
  exit 1
fi
sandbox=$(adb shell run-as "$application" pwd | tr -d '\r')
if [[ "$sandbox" != "/data/user/0/$application" && "$sandbox" != "/data/data/$application" ]]; then
  echo "Unexpected sandbox for $application: '$sandbox'" >&2
  exit 1
fi
# Tauri resolves `app_data_dir()` to the activity's data directory - this
# sandbox, the folder named after the application ID - so everything the app
# wrote is here. The marker was written through the WebView above; if the path
# the app calls its own were some other package's directory, it would not be.
app_root=$(cat "$app_root_file")
if [[ "$app_root" != "$sandbox" ]]; then
  echo "The app reported its storage as '$app_root'; the device says $application's is '$sandbox'" >&2
  exit 1
fi
if ! adb shell run-as "$application" ls "$sandbox" | tr -d '\r' | grep -Fx "android-smoke-marker.txt" >/dev/null; then
  echo "$application did not write its storage to $sandbox" >&2
  adb shell run-as "$application" ls -la "$sandbox" >&2 || true
  exit 1
fi
# Inspect app-private bytes from the debug sandbox, without printing secrets.
key_file=$(mktemp)
sessions_file=$(mktemp)
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$key_file"
adb exec-out run-as "$application" cat "$sandbox/config/sessions.ini" > "$sessions_file"
python3 - "$key_file" "$sessions_file" <<'PYCODE'
import pathlib, sys
key, sessions = (pathlib.Path(p).read_bytes() for p in sys.argv[1:])
assert key.startswith(b'SSHBKST1'), 'vault key was not Android Keystore wrapped'
assert sessions.startswith(b'SSHBOSS-SESSION-VAULT-1$'), 'saved sites were not sealed'
for secret in (b'android-smoke-vault-site', b'testuser', b'testpass', b'127.0.0.1'):
    assert secret not in sessions, 'saved site metadata appeared in plaintext'
PYCODE
# Force-stop actually destroys the app process and its in-memory vault key.

restart_and_run reopen-vault

# Snapshot after reconnect, which may update the site's last-used metadata.
# The emulator is disposable; run-as is debug-only and does not expose a
# production UI or add a test hook to the application.
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$key_file"
adb exec-out run-as "$application" cat "$sandbox/config/sessions.ini" > "$sessions_file"
tampered=$(mktemp)
observed=$(mktemp)
for target in key sessions; do
  adb shell am force-stop "$application"
  if [[ "$target" == key ]]; then original=$key_file; dest=sessions.key; else original=$sessions_file; dest=sessions.ini; fi
  python3 - "$target" "$original" "$tampered" <<'PYCODE'
import pathlib, sys
target, src, dst = sys.argv[1:]
data = bytearray(pathlib.Path(src).read_bytes())
if target == 'key':
    assert data.startswith(b'SSHBKST1') and len(data) > 36
    data[-1] ^= 1  # corrupt the GCM authentication tag, not the format marker
else:
    marker = b'SSHBOSS-SESSION-VAULT-1$'
    assert data.startswith(marker) and len(data) > len(marker) + 8
    i = len(marker) + 4
    data[i] = ord('A') if data[i] != ord('A') else ord('B')
pathlib.Path(dst).write_bytes(data)
PYCODE
  adb shell run-as "$application" sh -c "'cat > config/$dest'" < "$tampered"
  restart_and_run "tampered-$target"
  adb exec-out run-as "$application" cat "$sandbox/config/$dest" > "$observed"
  cmp "$tampered" "$observed" || { echo "Damaged $dest was modified after refusal" >&2; exit 1; }
  # The other member of the pair must also remain unchanged.
  if [[ "$target" == key ]]; then other=sessions.ini; other_original=$sessions_file; else other=sessions.key; other_original=$key_file; fi
  adb exec-out run-as "$application" cat "$sandbox/config/$other" > "$observed"
  cmp "$other_original" "$observed" || { echo "Unmodified $other changed after refusal" >&2; exit 1; }
  adb shell am force-stop "$application"
  adb shell run-as "$application" sh -c "'cat > config/$dest'" < "$original"
done
# A clean restart must still recover and use the saved credential after restore.
restart_and_run reopen-vault
# Exercise backup restore in a fresh process and ensure its transaction keeps
# the existing device-bound key. The next restart verifies persisted recovery.
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$key_file"
restart_and_run backup-restore
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$observed"
cmp "$key_file" "$observed" || { echo "Full restore changed the destination Keystore-wrapped key" >&2; exit 1; }
if adb shell run-as "$application" test -e "$sandbox/config/.full-restore-journal"; then
  echo "Full restore left a pending journal" >&2; exit 1
fi
restart_and_run reopen-vault
# Carry an encrypted backup out of the disposable app, clear its data and
# Keystore, and restore into a fresh vault with a different password/master key.
portable_file=$(mktemp)
source_key=$(mktemp)
source_ssh_key=$(mktemp)
restart_and_run portable-export
key_id=$(python3 - "$portable_file" <<'PYCODE'
import json, re, sys
ref = json.load(open(sys.argv[1], encoding='utf-8'))['keyReference']
assert re.fullmatch(r'vaultkey://[a-f0-9]{32}', ref)
print(ref.removeprefix('vaultkey://'))
PYCODE
)
adb exec-out run-as "$application" cat "$sandbox/config/keys/$key_id.key.vault" > "$source_ssh_key"
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$source_key"
adb shell am force-stop "$application"
if [[ $(adb shell pm clear "$application" | tr -d '\r') != Success ]]; then
  echo "Could not clear disposable Android app data" >&2; exit 1
fi
adb shell pm grant "$application" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
restart_and_run portable-setup
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$key_file"
if cmp -s "$source_key" "$key_file"; then
  echo "Fresh destination unexpectedly reused the source vault envelope" >&2; exit 1
fi
restart_and_run portable-import
adb exec-out run-as "$application" cat "$sandbox/config/keys/$key_id.key.vault" > "$observed"
if cmp -s "$source_ssh_key" "$observed"; then
  echo "Destination SSH key ciphertext was not rewrapped" >&2; exit 1
fi
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$observed"
cmp "$key_file" "$observed" || { echo "Portable restore changed the destination vault key" >&2; exit 1; }
restart_and_run portable-reopen
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$observed"
cmp "$key_file" "$observed" || { echo "Destination vault key changed after restart" >&2; exit 1; }
# A corrupt journal must gate access and survive the failed recovery attempt.
# This deliberately does not claim to reproduce a mid-transaction power loss.
adb exec-out run-as "$application" cat "$sandbox/config/sessions.ini" > "$sessions_file"
adb shell am force-stop "$application"
printf 'invalid journal fixture' > "$tampered"
adb shell run-as "$application" sh -c "'cat > config/.full-restore-journal'" < "$tampered"
restart_and_run damaged-journal
adb exec-out run-as "$application" cat "$sandbox/config/.full-restore-journal" > "$observed"
cmp "$tampered" "$observed" || { echo "Failed recovery changed the journal" >&2; exit 1; }
adb exec-out run-as "$application" cat "$sandbox/config/sessions.ini" > "$observed"
cmp "$sessions_file" "$observed" || { echo "Failed recovery changed saved sites" >&2; exit 1; }
adb exec-out run-as "$application" cat "$sandbox/config/sessions.key" > "$observed"
cmp "$key_file" "$observed" || { echo "Failed recovery changed the vault key" >&2; exit 1; }
adb shell am force-stop "$application"
adb shell run-as "$application" rm config/.full-restore-journal
restart_and_run portable-reopen
# Exercise a real persisted tree grant, obtained only through the OS picker.
node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" saf-pick-start
python3 tools/android_select_saf_folder.py
# A provider-backed file one byte above the per-document cap, isolated so
# other synchronization fixtures cannot accidentally traverse it.
# A separate remote fixture tests WebDAV-to-provider refusal. A sparse host
# file avoids checking a large binary into the repository; the server is the
# disposable loopback fixture with test-only credentials.
oversize_download_fixture=$(mktemp)
truncate -s 67108865 "$oversize_download_fixture"
curl --fail --silent --show-error --user testuser:testpass \
  --upload-file "$oversize_download_fixture" "http://127.0.0.1:$port/oversize-download.bin" >/dev/null
adb shell mkdir -p /sdcard/Documents/SSHBoss-Ungranted-Smoke/cap-fixture
adb shell "dd if=/dev/zero of=/sdcard/Documents/SSHBoss-Ungranted-Smoke/cap-fixture/oversize.bin bs=1048576 count=64 && printf x >> /sdcard/Documents/SSHBoss-Ungranted-Smoke/cap-fixture/oversize.bin"
node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" saf-pick-finish
adb shell rm /sdcard/Documents/SSHBoss-Ungranted-Smoke/cap-fixture/oversize.bin
if [[ $(adb shell cat /sdcard/Documents/SSHBoss-Ungranted-Smoke/marker.txt | tr -d '\r') != saf-edited ]]; then
  echo "SAF provider did not persist edited bytes" >&2; exit 1
fi
# A mixed valid/invalid URI was rejected after the first file opened. No
# partial incoming staging file may survive that failure.
adb shell run-as "$application" test -d cache/incoming-shares
if adb shell run-as "$application" find cache/incoming-shares -type f | tr -d '\r' | grep -q .; then
  echo "Rejected share left a staged file" >&2; exit 1
fi
restart_and_run saf-reopen
# Force publication to fail without damaging any existing manifests, then
# verify a real SEND survives the error and a process restart.
adb shell run-as "$application" sh -c "'if [ -d config/shell-manifests ]; then mv config/shell-manifests config/shell-manifests-smoke-backup; fi; touch config/shell-manifests'"
share_uri='content://com.android.externalstorage.documents/tree/primary%3ADocuments%2FSSHBoss-Ungranted-Smoke/document/primary%3ADocuments%2FSSHBoss-Ungranted-Smoke%2Fmarker.txt'
adb shell am start -n "$application/.MainActivity" -a android.intent.action.SEND -t text/plain --eu android.intent.extra.STREAM "$share_uri"
node tools/android_emulator_smoke.mjs "$port" "$application" "$app_root_file" share-fail
adb shell am force-stop "$application"
adb shell run-as "$application" sh -c "'rm config/shell-manifests; if [ -d config/shell-manifests-smoke-backup ]; then mv config/shell-manifests-smoke-backup config/shell-manifests; fi'"
restart_and_run share-intent
# Enroll only on this disposable emulator, then exercise the real system
# BiometricPrompt and Keystore CryptoObject across a process restart.
exercise_biometrics
echo "Installed application ID and its install directory verified: $application ($sandbox)"
