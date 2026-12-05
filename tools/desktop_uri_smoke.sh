#!/usr/bin/env bash
# Desktop discovery, scheme selection and URI delivery for an installed prefix.
#
# The prefix smokes used to launch the installed entry by naming its file
# (`gio launch <entry> <uri>`), which proves GIO can execute an entry somebody
# points at. It does not prove what the ledger's rows claim: that the desktop's
# own database discovers the entry from a prefix that is not on PATH, selects it
# as the handler for a transfer scheme, and delivers a URL through that
# selection to the prefix's own executable. This asserts each of those in order,
# and every failure path prints the facts that separate its causes - which entry
# was read, what the database said, which process owned the window, and what
# that process's executable resolved to.
#
# It is a headless runner's claim, not a desktop session's: the selection is
# read from the same XDG database a session reads, but no compositor, file
# manager or user preference is involved, and the tools are stubbed by
# tools/tests/test_desktop_uri_smoke.py to prove this script's logic rather than
# GIO's.
set -euo pipefail

prefix=${1:?pass the installed prefix}
label=${2:?pass a label for the logs}
uri=${SSHBOSS_URI_SMOKE_URI:-sftp://example.invalid/}
scheme=${SSHBOSS_URI_SMOKE_SCHEME:-x-scheme-handler/sftp}
budget=${SSHBOSS_URI_SMOKE_BUDGET:-120}
wm_budget=${SSHBOSS_URI_SMOKE_WM_BUDGET:-30}

entry=$prefix/share/applications/sshboss.desktop
executable=$prefix/bin/sshboss-gui

fail() {
  echo "::error::[$label] $*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || fail "$1 is not installed, so this claim cannot be made here"
}

# ---------------------------------------------------------------- the entry
[[ -f $entry ]] || fail "no desktop entry at $entry"
[[ -x $executable ]] || fail "the entry's executable $executable is not executable"

exec_line=$(sed -n 's/^Exec=//p' "$entry" | head -n 1)
[[ -n $exec_line ]] || fail "the entry has no Exec line"
# GIO checks the first Exec word for existence before expanding field codes, so
# an entry naming a bare `sshboss-gui` only launches while the prefix is on PATH
# - which is exactly what a custom prefix is not.
case $exec_line in
  *"$executable"*) ;;
  *) fail "Exec does not name the prefix executable: $exec_line" ;;
esac
case $exec_line in
  *%u*) ;;
  *) fail "Exec takes no URL argument, so a scheme delivery has nowhere to go: $exec_line" ;;
esac
case $exec_line in
  *debian/*|*/DEBIAN/*|*tmp*/debian*)
    fail "Exec leaked a packaging or staging path: $exec_line" ;;
esac
try_line=$(sed -n 's/^TryExec=//p' "$entry" | head -n 1)
[[ -n $try_line ]] || fail "the entry has no TryExec line"
case $try_line in
  /*) ;;
  *) fail "TryExec is a PATH lookup rather than the prefix executable: $try_line" ;;
esac
grep -q "^MimeType=.*$scheme;" "$entry" ||
  fail "the entry does not advertise $scheme, so the database cannot select it"
grep -q "^Icon=" "$entry" || fail "the entry has no Icon line"

if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "$entry" || fail "desktop-file-validate refused $entry"
fi

# ------------------------------------------- discovery in the desktop's own data
# An isolated XDG home keeps the runner's own defaults out of the answer, and
# the prefix joins XDG_DATA_DIRS the way a session's data dirs would.
xdg_data_home=$(mktemp -d)
xdg_config_home=$(mktemp -d)
cleanup() { rm -rf "$xdg_data_home" "$xdg_config_home"; }
trap cleanup EXIT
export XDG_DATA_HOME=$xdg_data_home
export XDG_CONFIG_HOME=$xdg_config_home
# The prefix goes first, so an entry of the same id anywhere else loses to it -
# and the system directories stay in the list, because the basedir spec says an
# unset XDG_DATA_DIRS means /usr/local/share:/usr/share, and a tool that reads the
# variable rather than falling back sees only what is named here. Setting it to the
# prefix alone is what the run at 4629b65 did, and its annotations show
# XDG_DATA_DIRS=/tmp/.../custom prefix/share with nothing else: no shared-mime-info
# database in the search path, which is one candidate for a query that answers
# nothing about a type it cannot look up. Attribution below still requires the
# window's /proc/<pid>/exe to be the prefix's own executable, so a system entry of
# the same name cannot stand in for this install.
export XDG_DATA_DIRS="$prefix/share:${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"

need update-desktop-database
need xdg-mime
# gio is not optional: it is the resolver the claim is asserted on and the tool
# both deliveries go through.
need gio
update-desktop-database "$prefix/share/applications" ||
  fail "update-desktop-database refused $prefix/share/applications"
cache=$prefix/share/applications/mimeinfo.cache
[[ -f $cache ]] || fail "no mimeinfo.cache was written for the prefix's applications directory"
grep -q "^$scheme=.*sshboss\.desktop" "$cache" ||
  fail "the prefix's mimeinfo.cache does not list sshboss.desktop for $scheme: $(cat "$cache")"

# An empty or wrong answer has at least four separate causes - no mimeapps.list
# was written, one was written where the query does not look, the entry is not in
# the database the query reads, or a system default outranks the one just written
# - and the answer alone does not say which.
#
# The evidence has to be a workflow notice on stdout. This step is a plain `run:`
# with no wrapper, so unlike the Android scripts - which tools/run_cargo_ci.py
# turns into up to nine chunked ::error annotations from the child's combined
# output - nothing printed here reaches an annotation except a workflow command,
# and the job log lives on a blob host that a reader of the annotations cannot
# open. Evidence on stderr alone is evidence nobody can see: three commits in a
# row reported "the desktop selected ''" and nothing else, and the cause printed
# to the log went unread every time.
notice() {
  local text=${1//%/%25}
  printf '::notice::[%s] %s\n' "$label" "${text//$'\r'/%0D}"
}

selection_evidence() {
  notice "XDG_CONFIG_HOME=$XDG_CONFIG_HOME"
  notice "XDG_DATA_DIRS=$XDG_DATA_DIRS"
  local list
  for list in "$XDG_CONFIG_HOME/mimeapps.list" \
              "$xdg_data_home/applications/mimeapps.list" \
              /usr/share/applications/mimeapps.list; do
    if [[ -f $list ]]; then
      notice "$list: $(grep -F "$scheme=" "$list" || echo "no row for $scheme")"
    else
      notice "$list: absent"
    fi
  done
  notice "xdg-mime query default $scheme -> '${selected:-}'"
  if command -v gio >/dev/null 2>&1; then
    notice "gio mime $scheme -> $(gio mime "$scheme" 2>&1 | head -n 3 | tr '\n' '|' || true)"
  fi
  notice "$cache: $(grep -F "$scheme=" "$cache" || echo 'no row')"
}

xdg-mime default sshboss.desktop "$scheme" ||
  fail "the desktop refused to make sshboss.desktop the default for $scheme"

# What the desktop was asked to do and what one witness says afterwards are two
# different things, and at 4629b65 the annotations proved they can disagree on a
# runner without contradicting the claim:
#   /tmp/.../mimeapps.list: x-scheme-handler/sftp=sshboss.desktop
#   gio mime x-scheme-handler/sftp -> Default application for
#     "x-scheme-handler/sftp": sshboss.desktop
#   xdg-mime query default x-scheme-handler/sftp -> ''
# The registration landed where the desktop reads it, and the resolver the
# delivery below actually goes through - gio, which is what `gio open` uses -
# names the entry. So the claim rests on those two facts, and xdg-mime's own
# read-back is reported beside them instead of being the verdict. Four commits
# failed this step on that query alone, with the prefix install, the mime cache
# and the window it launches all fine, and each failure skipped the rest of the
# job - which is a high price for one witness's opinion.
registered="$XDG_CONFIG_HOME/mimeapps.list"
if [[ ! -f $registered ]]; then
  selection_evidence
  fail "the desktop accepted the registration but wrote no $registered"
fi
if ! grep -q "^$scheme=sshboss\.desktop" "$registered"; then
  selection_evidence
  fail "the registration in $registered does not name sshboss.desktop for $scheme: $(cat "$registered")"
fi
selected=$(xdg-mime query default "$scheme" || true)
# No `head` here: gio prints more lines than the one wanted, and a `head` that
# exits early sends SIGPIPE back through the pipeline, which `set -o pipefail`
# turns into a failed assignment and `set -e` into a silent exit. Read all of it,
# keep the first answer, and let a gio that fails or prints nothing show up as an
# empty resolution that the check below reports with its evidence.
resolved=$(gio mime "$scheme" 2>/dev/null | sed -n 's/^Default application for .*: //p' || true)
resolved=${resolved%%$'\n'*}
if [[ $resolved != sshboss.desktop ]]; then
  selection_evidence
  fail "the desktop resolved '$resolved' for $scheme, not sshboss.desktop"
fi
if [[ $selected != sshboss.desktop ]]; then
  notice "xdg-mime query default answered '$selected' for $scheme while $registered names sshboss.desktop and gio resolves it, so the query is reported rather than asserted: the delivery below goes through gio"
fi
echo "[$label] the prefix's entry is discovered and selected for $scheme"

# ------------------------------------------------------- delivery to a window
# Two deliveries, one attribution each. `gio launch` names the entry; `gio open`
# does not - it asks the database for the scheme's default, which is the
# selection asserted above. Both have to end in a visible window owned by a
# process whose executable is the prefix's own.
export SSHBOSS_URI_PREFIX=$prefix SSHBOSS_URI_LABEL=$label SSHBOSS_URI_URI=$uri
export SSHBOSS_URI_BUDGET=$budget SSHBOSS_URI_WM_BUDGET=$wm_budget
export SSHBOSS_URI_DATA_HOME=$xdg_data_home SSHBOSS_URI_CONFIG_HOME=$xdg_config_home
need xvfb-run
xvfb-run -a bash -euo pipefail <<'LAUNCH'
prefix=$SSHBOSS_URI_PREFIX
label=$SSHBOSS_URI_LABEL
uri=$SSHBOSS_URI_URI
budget=$SSHBOSS_URI_BUDGET
wm_budget=$SSHBOSS_URI_WM_BUDGET
executable=$prefix/bin/sshboss-gui
wanted=$(realpath "$executable")

fail() {
  echo "::error::[$label] $*" >&2
  exit 1
}

# What was on the display when a window never appeared, which is the fact the
# old inline smoke threw away along with the launcher's exit status.
diagnose() {
  local how=$1
  echo "[$label] $how: no SSHBoss window within $budget seconds" >&2
  { xdotool search --name '' getwindowname %@ 2>/dev/null || echo "  (no windows at all)"; } >&2
  { pgrep -a -f "$executable" || echo "  (no process from $executable)"; } >&2
  command -v gio >/dev/null 2>&1 && { gio version 2>&1 || true; } >&2
}

openbox >/dev/null 2>&1 &
wm=$!
app_pids=()
cleanup() {
  local pid
  for pid in "${app_pids[@]:-}"; do
    [[ -n $pid ]] && kill "$pid" 2>/dev/null || true
  done
  pkill -f "^$executable" 2>/dev/null || true
  kill "$wm" 2>/dev/null || true
}
trap cleanup EXIT

# A window manager that is not up yet leaves the application mapping a window
# nobody manages, and the poll below then waits for a visible window that never
# becomes one. Wait for the manager to own the root window instead of sleeping.
for _ in $(seq 1 "$wm_budget"); do
  xprop -root _NET_SUPPORTED >/dev/null 2>&1 && break
  kill -0 "$wm" 2>/dev/null || fail "the window manager exited before managing the screen"
  sleep 1
done
xprop -root _NET_SUPPORTED >/dev/null 2>&1 || fail "the window manager never managed the screen"

attribute() {
  # $1 names the delivery. The window has to belong to the prefix's executable:
  # a system-wide install on the runner would otherwise satisfy the name search
  # and the prefix claim would be unearned.
  local how=$1 window='' pid='' exe=''
  for _ in $(seq 1 "$budget"); do
    window=$(xdotool search --onlyvisible --name '^SSHBoss' 2>/dev/null | head -n 1 || true)
    [[ -n $window ]] && break
    sleep 1
  done
  [[ -n $window ]] || { diagnose "$how"; exit 1; }
  pid=$(xdotool getwindowpid "$window" 2>/dev/null || true)
  [[ -n $pid ]] || fail "$how: window $window reports no owning process"
  exe=$(realpath "/proc/$pid/exe" 2>/dev/null || true)
  [[ -n $exe ]] || fail "$how: /proc/$pid/exe could not be read, so the window is not attributable"
  [[ $exe == "$wanted" ]] ||
    fail "$how: the window belongs to $exe, not the prefix executable $wanted"
  app_pids+=("$pid")
  echo "[$label] $how delivered $uri to window $window, pid $pid, $exe"
}

launch_log=$(mktemp)
gio launch "$prefix/share/applications/sshboss.desktop" "$uri" >"$launch_log" 2>&1 ||
  { cat "$launch_log" >&2; fail "gio launch of the prefix's entry failed"; }
attribute "the named entry"
pkill -f "^$executable" 2>/dev/null || true
for _ in $(seq 1 30); do
  xdotool search --onlyvisible --name '^SSHBoss' >/dev/null 2>&1 || break
  sleep 1
done

gio open "$uri" >"$launch_log" 2>&1 ||
  { cat "$launch_log" >&2; fail "gio open of $uri failed, so the selected handler did not run"; }
attribute "the database's selection"
rm -f "$launch_log"
LAUNCH

echo "[$label] the prefix install is discovered, selected and delivered: $uri"
