#!/usr/bin/env bash
# Real native window test on a disposable writable executable directory.
set -euo pipefail
binary=${1:?pass the built linscp-gui path}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/app" "$work/config"
cp "$binary" "$work/app/linscp-gui"
chmod 755 "$work/app" "$work/app/linscp-gui"
export LINSCP_CONFIG_DIR="$work/config" APPDIR_TEST="$work/app"
export WEBKIT_DISABLE_COMPOSITING_MODE=1 WEBKIT_DISABLE_DMABUF_RENDERER=1 LIBGL_ALWAYS_SOFTWARE=1
xvfb-run -a bash -euo pipefail <<'SCRIPT'
openbox > /dev/null 2>&1 & wm=$!
app=''
cleanup() { if [[ -n "$app" ]]; then kill "$app" 2>/dev/null || true; wait "$app" 2>/dev/null || true; fi; kill "$wm" 2>/dev/null || true; }
trap cleanup EXIT
start() {
  "$APPDIR_TEST/linscp-gui" >"$APPDIR_TEST/gui.log" 2>&1 & app=$!
  local win=''
  for i in $(seq 1 120); do
    kill -0 "$app" 2>/dev/null || { cat "$APPDIR_TEST/gui.log"; echo 'GUI exited early' >&2; exit 1; }
    win=$(xdotool search --onlyvisible --pid "$app" --name '^LinSCP' 2>/dev/null | head -n 1 || true)
    [[ -n "$win" ]] && break
    sleep 1
  done
  [[ -n "$win" ]] || { cat "$APPDIR_TEST/gui.log"; echo 'No GUI window' >&2; exit 1; }
  xdotool windowactivate --sync "$win"
  # The native window appears before the webview boot and its password focus.
  sleep 5
}
stop() { kill "$app"; wait "$app" 2>/dev/null || true; app=''; sleep 1; }
# The backend holds the stable lock for the lifetime of an unlocked vault.
assert_vault_lock() {
  python3 - "$APPDIR_TEST/linscp.dat.lock" "$1" <<'PY'
import fcntl, pathlib, sys
with pathlib.Path(sys.argv[1]).open('r+b') as lock:
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = False
    except BlockingIOError:
        locked = True
    assert locked == (sys.argv[2] == 'held'), 'unexpected vault lock state'
PY
}
start
[[ ! -e "$APPDIR_TEST/linscp.dat" ]]
xdotool type --clearmodifiers 'correct vault password'
xdotool key Tab
xdotool type --clearmodifiers 'correct vault password'
xdotool key Return
for i in $(seq 1 45); do [[ -f "$APPDIR_TEST/linscp.dat" ]] && break; sleep 1; done
[[ -f "$APPDIR_TEST/linscp.dat" ]] || { cat "$APPDIR_TEST/gui.log"; echo 'Setup did not create the application vault' >&2; exit 1; }
python3 - "$APPDIR_TEST/linscp.dat" <<'PY'
import pathlib, sys
value = pathlib.Path(sys.argv[1]).read_bytes()
assert value.startswith(b'LSCPDAT1') and b'correct vault password' not in value
PY
[[ $(stat -c '%a' "$APPDIR_TEST") == 755 ]]
[[ $(stat -c '%a' "$APPDIR_TEST/linscp.dat") == 600 ]]
sleep 2
assert_vault_lock held
cp "$APPDIR_TEST/linscp.dat" "$APPDIR_TEST/before"
stop
assert_vault_lock free
start
assert_vault_lock free
xdotool type --clearmodifiers 'incorrect password'
xdotool key Return
sleep 3
assert_vault_lock free
cmp "$APPDIR_TEST/before" "$APPDIR_TEST/linscp.dat"
# A failed attempt selects the existing password input.
xdotool type --clearmodifiers 'correct vault password'
xdotool key Return
sleep 3
kill -0 "$app"
assert_vault_lock held
cmp "$APPDIR_TEST/before" "$APPDIR_TEST/linscp.dat"
[[ ! -e "$LINSCP_CONFIG_DIR/sessions.key" && ! -e "$LINSCP_CONFIG_DIR/sessions.ini" ]]
echo 'Native GUI setup, wrong-password refusal and correct unlock passed.'
SCRIPT
