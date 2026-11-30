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
import threading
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

    def stub_pidof(self, before_echo=''):
        """The device's `pidof`, optionally doing something on the way to it."""
        stub = self.bindir / 'pidof'
        stub.write_text(f'#!/bin/sh\n{before_echo}echo {self.app.pid}\n', encoding='utf-8')
        stub.chmod(0o755)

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

    def write(self, relative, delay, contents=b'sealed'):
        def publish():
            time.sleep(delay)
            path = self.data / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        thread = threading.Thread(target=publish, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 60)

    def remove(self, relative, delay):
        def unpublish():
            time.sleep(delay)
            (self.data / relative).unlink(missing_ok=True)
        thread = threading.Thread(target=unpublish, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 60)

    def test_pauses_the_app_once_the_journal_and_a_published_key_exist(self):
        self.write(JOURNAL, 0.2)
        self.write(KEY, 0.3)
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
        self.write(JOURNAL, 0.2)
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
        self.write(KEY, 0.2)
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
        self.write(KEY, 0.1)
        self.write(JOURNAL, 0.2)
        self.stub_pidof('rm -f config/.full-restore-journal\n')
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
        self.assertLess(stop, attempt.index('key_published && published=yes'))
        self.assertEqual(attempt.count('kill -CONT $p'), 1,
                         'a declined pause must resume the application')
        self.assertLess(attempt.index('kill -CONT $p'), attempt.index('exit 1'))

    def test_a_transaction_that_finished_says_so_without_spending_the_budget(self):
        """A committed restore is a different failure from a slow app start."""
        self.write(JOURNAL, 0.2)
        self.remove(JOURNAL, 0.8)
        result, elapsed = self.watch(300)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('WATCHER_CLOSED', result.stdout)
        # 3000 polls of 0.1 s is minutes; recognizing the closed window is not.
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
        # A missed window has three distinct causes; the message names the one
        # that happened instead of leaving a single wording for all of them.
        failure = harness[harness.index('Did not pause an active'):]
        self.assertIn('${watch_result', failure.split('\n')[1])
        self.assertIn('WATCHER_PAUSED', harness)


if __name__ == '__main__':
    unittest.main()
