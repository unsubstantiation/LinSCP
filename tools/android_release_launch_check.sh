#!/usr/bin/env bash
# Prove the signed release APK runs on a device.
#
# The WebView smoke test drives the page through its DevTools endpoint, which
# only a debuggable build has (prepare_android_project.py enables it under
# BuildConfig.DEBUG), so the artifact that actually ships cannot be driven that
# way. What a device can still answer is whether the release build installs,
# starts, keeps running as a non-debuggable package of the configured
# application ID, and stays free of the fatal exceptions a minified build
# introduces at startup.
set -euo pipefail
application=$(python3 tools/android_application_id.py)
apk=android-artifacts/sshboss-android-release.apk
if [[ ! -f "$apk" ]]; then
  echo "Missing $apk; run tools/verify_android_apk.py --build-type release first" >&2
  exit 1
fi
# Record identity and environment on every attempt, including early failures.
echo "::notice title=Release APK identity::sha256 $(sha256sum "$apk" | cut -d' ' -f1)"
ro_debuggable=$(adb shell getprop ro.debuggable 2>/dev/null | tr -d '\r' || true)
echo "::notice title=Release device::ro.debuggable ${ro_debuggable:-unreadable}; fingerprint $(adb shell getprop ro.build.fingerprint | tr -d '\r')"
adb shell dumpsys webviewupdate || true
if [[ ${SSHBOSS_REQUIRE_USER_BUILD:-0} == 1 && $ro_debuggable != 0 ]]; then
  echo "::error title=Release user-image check::expected ro.debuggable=0, got ${ro_debuggable:-unreadable}; refusing an invalid test environment" >&2
  exit 1
fi
# Android refuses to replace an install whose signing key changed, and the debug
# APK the smoke test used is signed with the development key.
adb uninstall "$application" >/dev/null 2>&1 || true
adb install "$apk"
adb logcat -c || true
adb shell am start -n "$application/.MainActivity"
pid=
for _ in $(seq 1 90); do
  pid=$(adb shell pidof "$application" | tr -d '\r' || true)
  [[ -n "$pid" ]] && break
  sleep 1
done
if [[ -z "$pid" ]]; then
  adb logcat -d -t 500 || true
  echo "$application did not start" >&2
  exit 1
fi
# A minified release build that dies on its first frame is exactly the failure
# the debug build cannot show, so give it time to fail before believing it.
sleep 10
if ! adb shell pidof "$application" | tr -d '\r' | grep -Fx "$pid" >/dev/null; then
  adb logcat -d --pid="$pid" -t 500 || true
  echo "$application stopped running after starting; the release build is not usable" >&2
  exit 1
fi
if adb logcat -d --pid="$pid" -t 500 | grep -q 'FATAL EXCEPTION'; then
  adb logcat -d --pid="$pid" -t 500 || true
  echo "$application raised a fatal exception while starting" >&2
  exit 1
fi
# The package, its install directory and its flags come from the system package
# manager, not from this repository's configuration, so none of the three can
# agree with a build that shipped something else.
if ! adb shell cmd package list packages --user 0 | tr -d '\r' \
    | sed -n 's/^package:\(.*\)$/\1/p' | grep -Fx "$application" >/dev/null; then
  echo "The installed package is not $application" >&2
  adb shell cmd package list packages --user 0 | tr -d '\r' | grep -i sshboss >&2 || true
  exit 1
fi
data_dir=$(adb shell dumpsys package "$application" | tr -d '\r' \
  | sed -n 's/^ *dataDir=\(.*\)$/\1/p' | head -n 1)
if [[ "$data_dir" != "/data/user/0/$application" && "$data_dir" != "/data/data/$application" ]]; then
  echo "Unexpected data directory for $application: '$data_dir'" >&2
  exit 1
fi
# `run-as` is the device's own answer to "is this package debuggable?".
if adb shell run-as "$application" pwd >/dev/null 2>&1; then
  echo "$application is debuggable; a signed release build must not be" >&2
  exit 1
fi
# The DevTools socket is what lets CI drive the debug build's WebView. The
# artifact that ships must not have one, or whoever can reach the device could
# inspect and script the window that holds the vault. The word boundary matters
# because one process id is a prefix of another: without it, some other app's
# socket named `..._12345` would convict this build's pid of 1234.
sockets=$(adb shell cat /proc/net/unix | tr -d '\r' | grep -E "webview_devtools_remote_${pid}\b" || true)
found_socket=0
# What the last line may claim about sockets. Empty means none was found; the
# other value is set only where a row was found and the device explains it.
socket_verdict=''
# Read before the branch rather than inside it, because the run that confirms
# anything about the artifact is the one that finds no socket at all - and that
# path used to print nothing about the image it found nothing on. `ro.debuggable`
# says whether this emulator hands a WebView host such a socket whether the build
# asked or not, so a verdict without it cannot be told apart from the same
# verdict on an image where the socket would have appeared anyway (D3).
ro_debuggable=$(adb shell getprop ro.debuggable 2>/dev/null | tr -d '\r' || true)
if [[ -n "$sockets" ]]; then
  found_socket=1
  echo "$application exposes a WebView DevTools socket in its release build:" >&2
  while read -r row; do
    inode=$(awk '{print $7}' <<<"$row")
    flags=$(awk '{print $4}' <<<"$row")
    # A name in /proc/net/unix is not an owner. Whose fd table holds the row's
    # inode says whether a live process is listening or whether the row is a
    # leftover from one that died - and a release build is not debuggable, so
    # this shell can read only the fd tables the device lets it read. "No owner I
    # may read" is a weaker claim than "nobody owns it", so the report says which
    # of the two it has.
    owners=$(adb shell "for fd in /proc/[0-9]*/fd/*; do t=\$(readlink \"\$fd\" 2>/dev/null); if [ \"\$t\" = \"socket:[$inode]\" ]; then echo \"\$fd\"; fi; done" 2>/dev/null |
      tr -d '\r' | cut -d/ -f3 | sort -u | paste -sd, - || true)
    # SO_ACCEPTCON is what makes a row an endpoint anything on the device can
    # dial, rather than one half of a connection somebody already made.
    case $flags in
      00010000) kind='listening, so anything on the device can connect to it' ;;
      *) kind="flags $flags, not a listening socket" ;;
    esac
    echo "  $row" >&2
    echo "    inode $inode: $kind; held by ${owners:-no fd table this shell may read}" >&2
  done <<<"$sockets"
  # Every DevTools socket on the device at that moment, and whether the pid its
  # name carries is still alive. A row whose pid is gone is a leftover from
  # something that died; a row whose pid is this process is the release build's
  # own. Without this, one matched row cannot be told apart from a device full of
  # them, and the debug build the WebView smoke ran twice in this same step is the
  # obvious other source.
  echo "  every WebView DevTools socket on the device right now:" >&2
  # A live process that is not this one, holding the same kind of row, is what
  # decides how much this check may claim: if the image hands such a socket to
  # every process that hosts a WebView, then this build having one says nothing
  # about this build. At 7254497 the row named pid 1526, which turned out to be
  # com.google.android.googlequicksearchbox:search - a Google-signed system
  # process nobody compiled with debugging in mind - and the check still refused
  # the artifact for a socket the image gave it.
  foreign_sockets=0
  foreign_first=''
  while read -r other; do
    [[ -n "$other" ]] || continue
    other_pid=$(awk -F'webview_devtools_remote_' '{print $2}' <<<"$other" | tr -dc '0-9')
    name=''
    if adb shell "[ -d /proc/${other_pid:-0} ]" >/dev/null 2>&1; then
      alive='alive'
      # A pid says nothing about whose socket it is; the process name does. At
      # 4629b65 a second row named pid 1552 and the report could not say whether
      # that was another app, a system process or this one under another name -
      # which is the difference between "this image enables debugging for anyone"
      # and "this release build enables it for itself".
      name=$(adb shell "cat /proc/${other_pid}/cmdline" 2>/dev/null | tr '\0' ' ' | tr -d '\r')
      if [[ "${other_pid:-}" != "$pid" ]]; then
        foreign_sockets=$((foreign_sockets + 1))
        [[ -n "$foreign_first" ]] || foreign_first="pid ${other_pid} (${name:-name unreadable})"
      fi
    else
      alive='gone, so this row is a leftover from a process that died'
    fi
    echo "    pid ${other_pid:-unparsed} (${name:-name unreadable}) is $alive: $other" >&2
  done <<<"$(adb shell cat /proc/net/unix | tr -d '\r' | grep -E 'webview_devtools_remote_[0-9]+' || true)"
  # What the device would enable it with, if this build did not. Chromium reads
  # command-line flags from /data/local/tmp for any app on a debuggable image,
  # `ro.debuggable` says whether this emulator is such an image, and the provider
  # says which WebView answered. These are the alternatives to "the release
  # library was built with debugging on", and none of them is visible in the
  # runner's own build tree, so a report that omits them leaves the two causes
  # looking the same.
  echo "  what the device itself could enable it with:" >&2
  echo "    ro.debuggable: ${ro_debuggable:-unreadable}" >&2
  for flags in /data/local/tmp/webview-command-line /data/local/tmp/chrome-command-line; do
    echo "    $flags: $(adb shell "cat $flags 2>/dev/null || echo absent" | tr -d '\r')" >&2
  done
  # Three lines, not one: `head -n 1` printed the heading "Current WebView Update
  # Service state" and dropped the provider it introduced, which is the only part
  # that says which WebView answered. Flattened because a report line is a line.
  provider=$(adb shell dumpsys webviewupdate --query 2>/dev/null | tr -d '\r' | head -n 3 | tr '\n' '|' || true)
  echo "    WebView provider: ${provider:-unreadable}" >&2
fi
# The same artifact's idle network surface: no TCP listener of its own, loopback
# or routable. `adb reverse` supplies the control row this check demands, because
# an attribution filter that matched nothing would pass for the wrong reason.
control_port=47821
adb reverse "tcp:$control_port" "tcp:$control_port"
python3 tools/check_android_listeners.py "$application" --foreign-listener "$control_port"
adb reverse --remove "tcp:$control_port"
if [[ $found_socket == 1 ]]; then
  # Only now: everything above needs the process alive, and a listener check
  # against an app this script had already killed would pass for the wrong
  # reason, which is the mistake this check exists to avoid.
  #
  # The fd scan cannot name an owner here - `adb shell` runs as `shell`, so it
  # cannot readlink the fd table of an app process or of adbd - and a name is not
  # an owner either. What a shell can do is watch the row across the app's own
  # death. A socket that goes when the process goes was that process's. One that
  # survives belongs to something else, and the likeliest something else is the
  # debug build the WebView smoke ran twice earlier in this same step: it opens
  # `webview_devtools_remote_<its pid>`, and pid reuse would hand this install a
  # row naming its own number.
  adb shell am force-stop "$application"
  survivors=$sockets
  for _ in $(seq 1 10); do
    survivors=$(adb shell cat /proc/net/unix | tr -d '\r' | grep -E "webview_devtools_remote_${pid}\b" || true)
    [[ -z "$survivors" ]] && break
    sleep 1
  done
  if [[ -n "$survivors" ]]; then
    echo "  the row SURVIVED force-stopping $application (pid $pid), so it is not this" >&2
    echo "  process's socket, and a socket named for a pid that is gone is a leftover:" >&2
    echo "$survivors" | sed 's/^/    /' >&2
    echo "::notice title=Release launch check::refused: the socket row named for $application (pid $pid) survived the app's own force-stop, so it is a leftover named for a reused pid" >&2
    exit 1
  fi
  echo "  the row went when $application (pid $pid) was force-stopped, so the release" >&2
  echo "  process itself opened it: this is the app, not a leftover from the smoke" >&2
  # Process attribution does not establish artifact-only causation. Keep the
  # existing confounded-image report only on a debuggable image with a foreign
  # row; never excuse a user-image socket because another process has one.
  # The independent user-build job drives this exact APK even if this check
  # refuses. The static native-library scan is complementary, not a proof
  # that no Java/plugin/provider path can enable debugging.
  if [[ $foreign_sockets -gt 0 && $ro_debuggable == 1 ]]; then
    echo "::notice title=Release launch check::the release process's socket row died with it, but $foreign_sockets other live process(es) hold the same kind of row (first $foreign_first, ro.debuggable ${ro_debuggable:-unreadable}): reported as the image's, not charged to this build" >&2
    echo "  $foreign_sockets other live process(es) on this device expose the same kind of" >&2
    echo "  row, the first being $foreign_first, with ro.debuggable ${ro_debuggable:-unreadable}:" >&2
    echo "  this image gives a WebView host such a socket whether its own code asked or" >&2
    echo "  not, so the row is reported rather than charged to this build. Whether the" >&2
    echo "  shipped library can ask is decided by the build step's scan of the .so." >&2
    socket_verdict=", and the WebView socket this image gives every host was reported rather than charged to this build"
  else
    echo "  a process-owned socket is not acceptable evidence of a secure release." >&2
    echo "  No inference that only the artifact caused it is justified by the" >&2
    echo "  absence of a foreign row; compare the same APK on a user image." >&2
    echo "::notice title=Release launch check::refused: release-process WebView socket; foreign rows $foreign_sockets, ro.debuggable ${ro_debuggable:-unreadable}; artifact-only cause remains unproven on a debuggable image" >&2
    exit 1
  fi
fi
# The image is named on the success path as well, and not only where a socket was
# found: "no socket" means something different on a user build than it does on an
# image that gives every WebView host one, and the run record has to say which of
# the two it saw (D3).
echo "::notice title=Release launch check::$application: not debuggable, no TCP listener of its own; socket rows matched for pid $pid: $found_socket, ro.debuggable ${ro_debuggable:-unreadable}$socket_verdict" >&2
echo "Signed release APK installs and runs as $application ($data_dir), not debuggable, with no TCP listener$socket_verdict, on an image whose ro.debuggable is ${ro_debuggable:-unreadable}"
