"""Behavioral coverage for the on-device restore interruption watcher.

The watcher runs on a phone under `run-as`, so CI never executes it there. What
CI can do is run the same POSIX script against a directory standing in for the
application's data directory and a process standing in for the application: the
logic that decides when an interruption window is open then becomes a testable
unit instead of a comment: a budget that no longer covers the app restart it
races against fails here rather than in an emulator run that reports a window
which never opened, and so does an observer that looks at the disk before it
stops the process that is still changing it.
"""
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WATCHER = ROOT / 'tools/android_pause_during_restore.sh'
HARNESS = ROOT / 'tools/android_emulator_smoke.sh'
PACKAGE = 'com.example.app'
JOURNAL = pathlib.Path('config/.full-restore-journal')
# A restored vault key is a 32 hex character id with one of these suffixes.
KEY = pathlib.Path('config/keys/0123456789abcdef0123456789abcdef.key.vault')


def process_state(pid):
    """The kernel's own answer to whether a process is stopped."""
    stat = pathlib.Path(f'/proc/{pid}/stat').read_text(encoding='utf-8')
    return stat[stat.rindex(')') + 2:].split()[0]


@unittest.skipUnless(sys.platform.startswith('linux'), 'needs procfs and SIGSTOP')
class RestoreInterruptionWatcherTests(unittest.TestCase):
    def setUp(self):
        self.data = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.data, True)
        # `pidof` on the device resolves the package; here it names the process
        # standing in for the app, so the watcher stops something observable.
        self.app = subprocess.Popen(['sleep', '120'])
        self.addCleanup(self.release_app)
        self.bindir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.bindir, True)
        self.stub_pidof()

    def stub_pidof(self, before_echo='', pid=None):
        """The device's `pidof`, optionally doing something on the way to it."""
        stub = self.bindir / 'pidof'
        stub.write_text(
            f'#!/bin/sh\n{before_echo}echo {pid if pid is not None else self.app.pid}\n',
            encoding='utf-8')
        stub.chmod(0o755)

    def stage(self, relative, contents=b'sealed'):
        """Put a file on disk now, before the watcher starts."""
        path = self.data / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)

    def stub_pidof_steps(self, steps):
        """Do each body on that lookup number, rather than on a wall clock.

        A `write(..., 0.1)` races the watcher's first attempt: on a loaded runner
        the file can be on disk before the first look, which turns "the restore
        committed after we started" into "the directory was already dirty" - run
        47480044404 failed exactly that way, reporting `WATCHER_NOTHING` for a
        directory that held one published key. The lookup is a step of the
        watcher's own, so counting it makes the sequence the test's decision.
        """
        counter = self.bindir / 'lookups'
        script = ['#!/bin/sh', 'n=0',
                  f'[ -f {counter} ] && n=$(cat {counter})',
                  'n=$((n + 1))',
                  f'echo $n > {counter}']
        for call in sorted(steps):
            script += [f'if [ "$n" = {call} ]; then', steps[call], 'fi']
        script.append(f'echo {self.app.pid}')
        stub = self.bindir / 'pidof'
        stub.write_text('\n'.join(script) + '\n', encoding='utf-8')
        stub.chmod(0o755)

    def unused_pid(self):
        """A pid nothing is running as, so a stop signal sent to it is refused."""
        probe = subprocess.Popen(['sleep', '0'])
        pid = probe.pid
        probe.wait(timeout=30)
        while pathlib.Path(f'/proc/{pid}').exists():
            pid += 1
        return pid

    def release_app(self):
        if self.app.poll() is None:
            try:
                os.kill(self.app.pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
            self.app.kill()
        self.app.wait(timeout=30)

    def watch(self, seconds):
        started = time.monotonic()
        result = subprocess.run(
            ['sh', str(WATCHER), PACKAGE, str(seconds)], cwd=self.data,
            capture_output=True, text=True, timeout=180,
            env=dict(os.environ, PATH=f'{self.bindir}:{os.environ["PATH"]}'))
        return result, time.monotonic() - started

    def test_pauses_the_app_once_the_journal_and_a_published_key_exist(self):
        # The journal opens on the first lookup and the key is published on the
        # second, so the pause has to wait for both rather than for a timer - and
        # a key with no journal beside it is a commit, not a window to interrupt.
        self.stub_pidof_steps({1: 'mkdir -p config; printf sealed > config/.full-restore-journal',
                               2: f'mkdir -p {KEY.parent}; printf sealed > {KEY}'})
        result, elapsed = self.watch(60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('WATCHER_PAUSED', result.stdout)
        self.assertEqual(process_state(self.app.pid), 'T')
        # The watcher confirms the stop through the kernel rather than assuming a
        # queued signal froze the process; if it cannot, it says so.
        self.assertIn('frozen=yes', result.stdout)
        self.assertLess(elapsed, 60, 'the pause should not need the whole budget')

    def test_a_journal_alone_is_not_an_interruption_window(self):
        """The point is to interrupt a restore that has already published."""
        self.stub_pidof_steps({2: 'mkdir -p config; printf sealed > config/.full-restore-journal'})
        result, _ = self.watch(8)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_NO_KEY', result.stdout)
        self.assertNotIn('WATCHER_PAUSED', result.stdout)
        self.assertNotEqual(process_state(self.app.pid), 'T')

    def test_a_restore_that_committed_unobserved_is_named_without_spending_the_budget(self):
        """The failure run 46418895540 reported only that its polls ran out.

        A full restore does its cryptography before its journal exists and then
        publishes files, so the whole transaction can fit between two looks. Keys
        that were not there when the watcher started, with no journal beside them,
        are that transaction having committed: saying so at once is what lets a red
        run distinguish a window it missed from an app that never got there.
        """
        self.stub_pidof_steps({1: f'mkdir -p {KEY.parent}; printf sealed > {KEY}'})
        result, elapsed = self.watch(300)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_COMMITTED', result.stdout)
        self.assertIn('config/keys held 1 published keys', result.stdout)
        self.assertNotEqual(process_state(self.app.pid), 'T')
        self.assertLess(elapsed, 30, 'a committed restore must not be polled for')

    def test_a_commit_that_races_the_pause_is_not_reported_as_a_pause(self):
        """The evidence is read from a process that can no longer change it.

        A restore that committed between the watcher's look at the disk and its
        `kill -STOP` used to be reported as an interruption, and the recovery
        phase then found no journal to recover (run 46369934108). The watcher now
        stops first and looks afterwards, so removing the journal from inside the
        process lookup - the last moment the application can still act - cannot
        produce a pause: the stop happens, the look sees the journal gone, and the
        watcher resumes the application and names the commit.
        """
        self.stage(JOURNAL)
        self.stub_pidof_steps({1: f'mkdir -p {KEY.parent}; printf sealed > {KEY}; rm -f config/.full-restore-journal'})
        result, elapsed = self.watch(60)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_COMMITTED', result.stdout)
        self.assertNotIn('WATCHER_PAUSED', result.stdout)
        # Declining a pause must not leave the application stopped.
        self.assertNotEqual(process_state(self.app.pid), 'T')
        self.assertLess(elapsed, 30, result.stdout)

    def test_the_stop_precedes_the_look_that_decides(self):
        """Order is the whole guarantee, so it is pinned rather than trusted.

        Reading the disk and then stopping leaves the reads describing a process
        that kept running while they were interpreted. Within one attempt the stop
        has to come first, and every path that declines a pause has to resume the
        application - a watcher that exits with the app stopped and no report
        would leave the harness force-stopping an app it never observed.
        """
        script = WATCHER.read_text(encoding='utf-8')
        attempt = script[script.index('while :; do'):]
        stop = attempt.index('kill -STOP')
        self.assertLess(stop, attempt.index('journal_open && open=yes'))
        # The key baseline describes the directory as the caller left it, so it is
        # read once before the loop - a baseline taken from the loop absorbs a
        # commit that lands inside a lookup (run 47480044404).
        baseline = script.index('keys_at_start=yes')
        self.assertLess(baseline, script.index('while :; do'),
                        'the key baseline must be read before the first lookup')
        self.assertNotIn('keys_at_start=yes', attempt,
                         'the baseline must not be re-read from inside an attempt')
        self.assertLess(stop, attempt.index('key_published && published=yes'))
        self.assertEqual(attempt.count('kill -CONT $p'), 1,
                         'a declined pause must resume the application')
        self.assertLess(attempt.index('kill -CONT $p'), attempt.index('exit 1'))

    def test_a_transaction_that_finished_says_so_without_spending_the_budget(self):
        """A committed restore is a different failure from a slow app start."""
        self.stage(JOURNAL)
        self.stub_pidof_steps({2: 'rm -f config/.full-restore-journal'})
        result, elapsed = self.watch(300)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_CLOSED', result.stdout)
        # 3000 polls of 0.1 s is minutes; recognizing the closed window is not.
        self.assertLess(elapsed, 30, result.stdout)
        self.assertNotEqual(process_state(self.app.pid), 'T')

    def test_a_directory_that_already_held_a_key_is_named_as_stale(self):
        """A dirty data directory is not a restore that committed.

        Run 47480044404 reported "no restore journal appeared" for a directory
        holding one published key, because the key baseline was read after the
        first stopped look and a commit landing there was absorbed into it. With
        the baseline read before the first stop, a key that was already on disk is
        reported as what it is: the caller's own state, and a reason the run cannot
        tell a commit from a fixture that was never cleared.
        """
        self.stage(KEY)
        result, elapsed = self.watch(3)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_STALE', result.stdout)
        self.assertIn('already held a published key', result.stdout)
        self.assertNotIn('WATCHER_NOTHING', result.stdout)
        self.assertLess(elapsed, 30, result.stdout)
        self.assertNotEqual(process_state(self.app.pid), 'T')

    def test_nothing_to_interrupt_is_reported_as_such(self):
        """Giving up says what was on disk, not only that it gave up."""
        result, _ = self.watch(2)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_NOTHING', result.stdout)
        self.assertIn('config/keys held 0 published keys', result.stdout)
        self.assertIn('sessions.ini present=no', result.stdout)
        self.assertIn(f'app pid {self.app.pid}', result.stdout)
        self.assertNotEqual(process_state(self.app.pid), 'T')

    def test_a_shell_that_may_not_stop_the_app_says_so_instead_of_reporting_nothing(self):
        """Being refused is a different fact from a window that never opened.

        The whole observation rests on SIGSTOP holding the restore still, and
        whether that signal may be sent is the platform's decision about the
        watcher's UID and domain, not the script's: run 46418895540 shows it
        granted on this emulator image, where the selective phase froze at poll
        96, but a build that refuses it makes every attempt fail while the
        restore runs to completion unobserved. Reported as `WATCHER_NOTHING`,
        that is indistinguishable from an application that never started a
        restore, and the harness would go widening the fixture for a window the
        platform held shut. A streak of refusals against one pid is the
        platform's answer; a pid that happened to exit is not, so only a streak
        is reported.
        """
        self.stub_pidof(pid=self.unused_pid())
        result, _ = self.watch(2)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_UNSTOPPABLE', result.stdout)
        self.assertRegex(result.stdout, r'refused \d+ consecutive stop signals')
        self.assertGreaterEqual(int(re.search(r'refused (\d+) consecutive', result.stdout).group(1)), 10)
        self.assertNotIn('WATCHER_NOTHING', result.stdout)

    def test_a_refusal_that_ends_is_not_reported_as_a_shell_that_may_not_stop(self):
        """A pid that exits refuses a stop once, and that is not a policy denial.

        The streak has to be against one process: the app is force-stopped and
        restarted around each phase, so a watcher that counted refusals across pids
        would name a normal restart as a shell it may not signal.
        """
        stub = self.bindir / 'pidof'
        # A pid that is reaped before it is echoed, so the stop is refused, and a
        # different one on every call, so no streak can form.
        stub.write_text('#!/bin/sh\nsleep 0 &\nchild=$!\nwait "$child"\necho "$child"\n',
                        encoding='utf-8')
        stub.chmod(0o755)
        result, _ = self.watch(2)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_NOTHING', result.stdout)
        self.assertNotIn('WATCHER_UNSTOPPABLE', result.stdout)


class RestoreInterruptionBudgetTests(unittest.TestCase):
    """The budget is a race against work the watcher does not control."""

    def watcher(self):
        return WATCHER.read_text(encoding='utf-8')

    def test_the_wall_clock_budget_outlasts_the_app_restart_it_starts_before(self):
        # The harness launches the import phase in the background and starts the
        # watcher immediately, so the budget also pays for the force-stop, the
        # cold app start, the wait for the WebView socket, the vault unlock and
        # the backup's key derivation. Run 46358255208 lost that race, and a poll
        # count cannot express it: run 46418895540 spent 3000 polls and reported
        # only the count.
        budget = int(re.search(r'budget=\$\{2:-(\d+)\}', self.watcher()).group(1))
        harness = HARNESS.read_text(encoding='utf-8')
        restart = re.search(
            r'restart_and_run\(\) \{.*?for _ in \$\(seq 1 (\d+)\); do(.*?)done',
            harness, re.S)
        self.assertIsNotNone(restart, 'the harness no longer waits for a restart')
        waits = int(restart.group(1))
        self.assertIn('sleep 1', restart.group(2))
        self.assertGreaterEqual(budget, waits * 3,
                                'the watcher budget must outlast the app restart')

    def test_the_harness_feeds_the_watcher_and_reports_its_reason(self):
        harness = HARNESS.read_text(encoding='utf-8')
        self.assertIn('< tools/android_pause_during_restore.sh', harness)
        self.assertIn('run-as "$application" sh -s -- "$application"', harness)
        # A missed window has several distinct causes; the message names the one
        # that happened instead of leaving a single wording for all of them.
        failure = harness[harness.index('Did not pause an active'):]
        self.assertIn('${watch_result', failure.split('\n')[1])
        self.assertIn('WATCHER_PAUSED', harness)


if __name__ == '__main__':
    unittest.main()
