#!/bin/sh
# Pause the application while a restore is mid-flight, for the harness that then
# interrupts it and checks recovery.
#
# This runs on the device: `adb shell run-as <package> sh -s -- <package>
# [seconds] < this file`, so the working directory is the application's own data
# directory, the shell is toybox, and the UID is the application's - which is why
# it may stop its own process. That permission is a policy fact about this build
# rather than something the script can assume, so a run of refusals from one
# process is reported as its own reason: a watcher that was never allowed to stop
# anything would otherwise report only that no journal appeared, and the harness
# would go widening a fixture for a window the platform held shut.
#
# No test hook and no artificial delay is added to production code for its
# benefit. What the harness may shape instead is how much work a restore does
# inside its own journal window: the export fixture leaves enough disposable keys
# in the full bundle that publishing them takes longer than one attempt takes to
# look.
#
# Polling happens here rather than over adb because separate round trips can let
# a fast restore commit after it was observed but before it was stopped.
#
# The stop comes first and the look decides. Checking the disk and *then* looking
# the process up and stopping it leaves a gap of several process spawns, and a
# restore that committed inside that gap was reported as one that had been
# interrupted - the recovery phase then found no journal to recover (run
# 46369934108). A stopped process cannot finish committing, so what is on disk
# after the stop is what an interruption would actually have left there, and a
# stop that turns out to be too early is undone and polling continues. That order
# also reduces sampling to a single requirement: any attempt whose look falls
# inside the window wins, instead of one that has to fall inside it *and* still
# beat the commit. A full restore needs that - its cryptography happens before
# the journal exists, so the journal covers only file publication, which run
# 46418895540 never once observed in 3000 looks.
#
# The budget is wall-clock seconds rather than a poll count, because what it has
# to cover is measured in seconds: the caller starts this before the app restart,
# so it pays for the force-stop, the cold app start, the wait for the WebView
# socket, the vault unlock and the backup's key derivation (run 46358255208 lost
# that race). A count also says nothing about how often the disk was looked at,
# which is why that run could report 3000 polls on an emulator that was skipping
# 181 frames at a time and nothing about what had happened.
#
# An attempt costs two processes - `pidof`, so that a restarted application is
# still found, and `sleep` - and the interval between attempts is what a window
# has to outlast. It is therefore chosen against the window, not against the
# budget: coarse enough that the watcher does not spend a core of the emulator it
# is trying to observe, fine enough that a journal covering a few hundred file
# publications is looked at several times. Once a journal has been seen open the
# interval tightens, because the transaction is live right now and what is still
# missing is the key publication beside it.
#
# Exits 0 only with the application stopped while both a journal and a published
# key are on disk; the caller force-stops it from there. Every other exit names
# which of the five things happened - the restore committed first, its journal
# came and went, it stayed open without publishing, no journal ever appeared, or
# the directory held a key before the watcher looked - and says what was on disk
# when it gave up, so a red run does not need its log to be understood.
package=$1
budget=${2:-300}
# While waiting for a transaction, and while one is known to be open.
wait_poll=0.02
open_poll=0.005
started=$(date +%s)
polls=0
seen=0
seen_at=0
app_pid=
keys_at_start=
# Consecutive stop signals one process refused. A shell outside the unconfined
# domain has no permission to stop an application, so the watcher can spend its
# whole budget being refused and still be able to say so; that is a different
# fact from a journal that never appeared, and only one of the two is a bug in
# the product.
refused=0
refused_pid=

journal_open() {
  test -f config/.full-restore-journal
}

key_published() {
  # A glob, not `find | grep`: this runs on every attempt, and a restored vault
  # key is always a file directly inside config/keys.
  for candidate in config/keys/*.key.vault; do
    test -e "$candidate" && return 0
    break
  done
  return 1
}

final_state() {
  # What was on disk when the watcher gave up: enough to tell a restore that
  # never ran from one that ran, published, and rolled itself back again.
  keys=0
  for candidate in config/keys/*.key.vault; do
    test -e "$candidate" || break
    keys=$((keys + 1))
  done
  ini=no
  test -f config/sessions.ini && ini=yes
  echo "config/keys held $keys published keys, sessions.ini present=$ini, app pid ${app_pid:-never appeared}"
}

# The key baseline describes the directory as the caller left it, so it is read
# once, before the first lookup and before anything is stopped. A commit that
# lands inside the stop-lookup window publishes its keys and removes its journal
# in the same instant, and a baseline read from a stopped look records that commit
# as state that was already there - which is what run 47480044404 reported: a
# directory holding one published key described as "no restore journal appeared".
if key_published; then keys_at_start=yes; else keys_at_start=no; fi

while :; do
  polls=$((polls + 1))
  # The clock costs a process, so it is read once every twenty attempts: the
  # budget is wall-clock, the polling does not have to be.
  if [ $((polls % 20)) -eq 0 ] && [ $(( $(date +%s) - started )) -ge "$budget" ]; then
    break
  fi
  p=$(pidof "$package")
  if [ -z "$p" ]; then
    sleep "$wait_poll"
    continue
  fi
  app_pid=$p
  # Stop before looking. What follows is read from a process that can no longer
  # change it, which is the difference between an observation and a guess.
  if ! kill -STOP $p; then
    # A refusal is only evidence about the policy when the same process refuses
    # repeatedly: a pid that just exited also refuses, once, and legitimately.
    if [ "$p" = "$refused_pid" ]; then
      refused=$((refused + 1))
    else
      refused=1
      refused_pid=$p
    fi
    sleep "$wait_poll"
    continue
  fi
  refused=0
  open=no
  published=no
  journal_open && open=yes
  key_published && published=yes
  if [ "$open" = yes ] && [ "$seen" = 0 ]; then seen=1; seen_at=$polls; fi
  if [ "$open" = yes ] && [ "$published" = yes ]; then
    # A queued signal is not yet a frozen process, so wait for the kernel to say
    # it stopped before trusting the files, then look once more.
    frozen=no
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      stat_line=
      [ -r "/proc/$p/stat" ] && read -r stat_line < "/proc/$p/stat"
      rest=${stat_line##*) }
      if [ "${rest%% *}" = T ]; then frozen=yes; break; fi
      sleep 0.05
    done
    if journal_open && key_published; then
      echo "WATCHER_PAUSED with the journal and a published key on disk, journal first seen at poll $seen_at, stopped at poll $polls after $(( $(date +%s) - started ))s, frozen=$frozen"
      exit 0
    fi
  fi
  kill -CONT $p
  if [ "$open" = yes ]; then
    # The tight interval is for the moment a transaction is known to be open and
    # its key publication is still missing. It is bounded, so a bundle that
    # publishes no keys at all cannot keep the watcher spawning at that rate for
    # as long as the restore runs.
    if [ $((polls - seen_at)) -le 100 ]; then sleep "$open_poll"; else sleep "$wait_poll"; fi
    continue
  fi
  if [ "$seen" = 1 ]; then
    # The journal was open and is gone again. The keys say whether the
    # transaction finished or undid itself; either way there is nothing to stop.
    if [ "$published" = yes ]; then
      echo "WATCHER_COMMITTED the restore published keys and removed its journal before an attempt could hold it, journal seen at poll $seen_at, given up at poll $polls after $(( $(date +%s) - started ))s, $(final_state)"
    else
      echo "WATCHER_CLOSED the journal came and went without ever publishing a key beside it, journal seen at poll $seen_at, given up at poll $polls after $(( $(date +%s) - started ))s, $(final_state)"
    fi
    exit 1
  fi
  if [ "$published" = yes ] && [ "$keys_at_start" = no ]; then
    # Keys that were not there before, and no journal: the whole transaction ran
    # between two attempts. Say so at once instead of polling out the budget.
    echo "WATCHER_COMMITTED the restore published keys and removed its journal before it was ever seen open, given up at poll $polls after $(( $(date +%s) - started ))s, $(final_state)"
    exit 1
  fi
  sleep "$wait_poll"
done

if [ "$seen" = 0 ] && [ "$refused" -ge 10 ]; then
  echo "WATCHER_UNSTOPPABLE the application refused $refused consecutive stop signals from this shell and was never held still, so nothing on disk could be trusted: $polls attempts over ${budget}s, $(final_state)"
elif [ "$seen" = 1 ]; then
  echo "WATCHER_NO_KEY the journal opened at poll $seen_at but no vault key was ever published beside it, $polls attempts over ${budget}s, $(final_state)"
elif [ "$keys_at_start" = yes ]; then
  # Keys were on disk before the first stop, so a commit cannot be told from a
  # data directory the caller never cleared: a restore that committed in the gap
  # before this watcher started looks exactly like one that was never attempted.
  # Naming that is the difference between "widen the fixture" and "clear the app".
  echo "WATCHER_STALE the data directory already held a published key before the first look, so a commit cannot be told from state left behind, $polls attempts over ${budget}s, $(final_state)"
else
  echo "WATCHER_NOTHING no restore journal appeared in $polls attempts over ${budget}s, $(final_state)"
fi
exit 1
