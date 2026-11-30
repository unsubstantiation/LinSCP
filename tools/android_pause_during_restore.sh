#!/bin/sh
# Pause the application while a restore is mid-flight, for the harness that then
# interrupts it and checks recovery.
#
# This runs on the device: `adb shell run-as <package> sh -s -- <package>
# [polls] < this file`, so the working directory is the application's own data
# directory, the shell is toybox, and the UID is the application's - which is
# why it may stop its own process. No test hook and no artificial delay is added
# to production code for its benefit.
#
# Polling happens here rather than over adb because separate round trips can let
# a fast restore commit after it was observed but before it was stopped.
#
# Stopping happens before the evidence is read, for the same reason from the
# other side: checking the journal and a published key and *then* looking the
# process up and stopping it leaves a gap of three process spawns, and a restore
# that committed inside that gap was reported as one that had been interrupted -
# the recovery phase then found no journal to recover (run 46369934108). A
# stopped process cannot finish committing, so what is on disk after the stop is
# what the interruption actually left there. A stop that turns out to be too
# early (nothing published yet) or too late (the journal is already gone) is
# undone and polling continues.
#
# The poll budget covers everything that happens before the journal exists, not
# just the publication window: the caller starts this before the app restart,
# the WebView boot, the vault unlock and the backup's own key derivation, and
# 600 polls were spent on those in run 46358255208, which then reported an
# interruption window that had never opened. Polling also stops early once the
# journal has come and gone, because that is the transaction finishing rather
# than a slow start. Every exit says which of the three happened, so a red run
# does not need its log to be understood.
#
# Exits 0 only with the application stopped while both a journal and a published
# key are on disk; the caller force-stops it from there.
seen=0
polls=${2:-3000}
for i in $(seq 1 "$polls"); do
  if test -f config/.full-restore-journal; then
    seen=1
    p=$(pidof "$1")
    if [ -n "$p" ] && kill -STOP $p; then
      # A queued signal is not yet a frozen process, so wait for the kernel to
      # say it stopped before trusting the files.
      frozen=no
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        stat_line=
        [ -r "/proc/$p/stat" ] && read -r stat_line < "/proc/$p/stat"
        rest=${stat_line##*) }
        if [ "${rest%% *}" = T ]; then frozen=yes; break; fi
        sleep 0.05
      done
      if test -f config/.full-restore-journal \
          && find config/keys -type f -name '*.key.vault' 2>/dev/null | grep -q .; then
        echo "WATCHER_PAUSED with the journal and a published key on disk, poll $i, frozen=$frozen"
        exit 0
      fi
      kill -CONT $p
    fi
  elif [ "$seen" = 1 ]; then
    echo "WATCHER_CLOSED the journal came and went before the app could be paused, poll $i"
    exit 1
  fi
  sleep 0.1
done
echo "WATCHER_BUDGET no restore journal appeared in $polls polls"
exit 1
