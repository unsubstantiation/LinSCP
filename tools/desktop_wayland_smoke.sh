#!/usr/bin/env bash
# Launch an installed SSHBoss under headless Weston and require a configured,
# committed GTK toplevel instead of treating a live process as a window.
#
# This was an inline step in debian-build.yml with four `exit 1` paths, none of
# which emitted a workflow command, so every one of them reached the annotations
# as the runner's generic "Process completed with exit code 1": Weston dying,
# Weston never opening its socket, the application dying, and the toplevel never
# configuring all looked identical, and the evidence - Weston's own log, the
# client's protocol trace, and which of the three requests was missing - stayed in
# the job log. It is a file for two reasons: the step can run it through
# tools/run_cargo_ci.py, which carries whatever it printed out as an annotation,
# and each refusal below names its own cause and the counts behind it.
set -euo pipefail

gui=${1:-sshboss-gui}

runtime=$(mktemp -d)
config=$(mktemp -d)
chmod 700 "$runtime"
export XDG_RUNTIME_DIR="$runtime" SSHBOSS_CONFIG_DIR="$config"
export WAYLAND_DISPLAY=sshboss-wayland-smoke XDG_SESSION_TYPE=wayland
export GDK_BACKEND=wayland LIBGL_ALWAYS_SOFTWARE=1
export WEBKIT_DISABLE_COMPOSITING_MODE=1 WEBKIT_DISABLE_DMABUF_RENDERER=1
unset DISPLAY

# The three requests that make a toplevel a window rather than a process: the
# title the configured window carries, the compositor's acknowledgement of a
# configuration, and a surface commit. Counted, not just grepped, so a timeout
# says which of the three never arrived.
# `grep -c` prints 0 and exits 1 when nothing matched, and prints nothing when
# the log is not there yet, so the default is applied after the substitution
# rather than with `|| echo 0`, which would print a second 0 beside the first.
count_requests() {
  title=$(grep -cE 'xdg_toplevel@[0-9]+\.set_title\("SSHBoss' wayland-smoke.log 2>/dev/null || true)
  ack=$(grep -cE 'xdg_surface@[0-9]+\.ack_configure' wayland-smoke.log 2>/dev/null || true)
  commit=$(grep -cE 'wl_surface@[0-9]+\.commit' wayland-smoke.log 2>/dev/null || true)
  title=${title:-0}
  ack=${ack:-0}
  commit=${commit:-0}
}

# One line per fact, flattened and with % escaped: a workflow command is a single
# line, a newline would truncate it and a bare % would corrupt it. The full logs
# go to stderr for the job log; the notices are what a reader of the annotations
# gets, since the log sits on a blob host they cannot open.
evidence() {
  count_requests
  echo "::notice::process $app: $(ps -o stat=,rss=,etime=,cmd= -p "$app" 2>&1 | tr "\n\r" "  " | sed "s/%/%25/g")" >&2
  echo "::notice::wayland requests seen: set_title=$title ack_configure=$ack commit=$commit" >&2
  echo "::notice::weston-smoke.log tail: $(tail -n 25 weston-smoke.log 2>/dev/null | tr "\n\r" "| " | sed "s/%/%25/g")" >&2
  echo "::notice::wayland-smoke.log tail: $(tail -n 25 wayland-smoke.log 2>/dev/null | tr "\n\r" "| " | sed "s/%/%25/g")" >&2
  echo "::notice::memory: $(grep -E "^(MemAvailable|MemTotal)" /proc/meminfo | tr "\n\r" "  " | sed "s/%/%25/g")" >&2
  echo "process $app: $(ps -o stat=,rss=,etime=,cmd= -p "$app" 2>&1)" >&2
  echo "weston-smoke.log:" >&2
  cat weston-smoke.log >&2 2>/dev/null || echo "  (absent)" >&2
  echo "wayland-smoke.log:" >&2
  cat wayland-smoke.log >&2 2>/dev/null || echo "  (absent)" >&2
}

app= compositor=
cleanup() {
  if [ -n "$app" ]; then kill "$app" 2>/dev/null || true; wait "$app" 2>/dev/null || true; fi
  if [ -n "$compositor" ]; then kill "$compositor" 2>/dev/null || true; wait "$compositor" 2>/dev/null || true; fi
  rm -rf "$runtime" "$config"
}
trap cleanup EXIT

weston --backend=headless-backend.so --use-pixman --socket="$WAYLAND_DISPLAY" --idle-time=0 --log=weston-smoke.log &
compositor=$!
for i in $(seq 1 30); do
  test -S "$runtime/$WAYLAND_DISPLAY" && break
  if ! kill -0 "$compositor" 2>/dev/null; then
    echo "::error::headless Weston exited before opening $WAYLAND_DISPLAY" >&2
    cat weston-smoke.log >&2 2>/dev/null || true
    exit 1
  fi
  sleep 1
done
if ! test -S "$runtime/$WAYLAND_DISPLAY"; then
  echo "::error::headless Weston never opened $runtime/$WAYLAND_DISPLAY within 30 seconds" >&2
  cat weston-smoke.log >&2 2>/dev/null || true
  exit 1
fi

WAYLAND_DEBUG=client "$gui" >wayland-smoke.log 2>&1 &
app=$!
for i in $(seq 1 120); do
  if ! kill -0 "$app" 2>/dev/null; then
    # The exit status is the fact an earlier version of this step discarded: a
    # crash, a refusal and a kill all printed the same sentence.
    wait "$app" && status=0 || status=$?
    echo "::error::$gui exited with status $status before a Wayland toplevel was configured" >&2
    evidence
    exit 1
  fi
  # Force the native Wayland backend and observe a configured, committed GTK
  # toplevel instead of treating process liveness as a window.
  count_requests
  if [ "$title" -gt 0 ] && [ "$ack" -gt 0 ] && [ "$commit" -gt 0 ]; then
    python3 tools/check_native_listeners.py "$app" "$SSHBOSS_CONFIG_DIR" --watch 3
    echo "Native SSHBoss Wayland toplevel configured and committed under headless Weston"
    # A pass publishes what it saw, so a green run is readable (D10): the three
    # protocol requests the claim rests on, counted.
    echo "::notice::wayland smoke passed: set_title=$title ack_configure=$ack commit=$commit on $WAYLAND_DISPLAY; listener check clean" >&2
    exit 0
  fi
  sleep 1
done
echo "::error::no configured and committed SSHBoss toplevel within 120 seconds: set_title=$title ack_configure=$ack commit=$commit" >&2
evidence
exit 1
