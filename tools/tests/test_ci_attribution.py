"""Environment attribution guards; no device or native GUI is simulated here."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class AttributionTests(unittest.TestCase):
    def test_user_image_guard_executes_and_fails_closed(self):
        script = (ROOT / 'tools/android_release_launch_check.sh').read_text()
        # Execute the real early environment/identity checks with only adb
        # stubbed. Stop before installation; this does not test device security.
        prefix = script[:script.index('# Android refuses to replace')]
        prefix = prefix.replace('application=$(python3 tools/android_application_id.py)',
                                'application=com.example.fixture')
        for value, expected in [('0', 0), ('1', 1), ('', 1)]:
            with self.subTest(ro_debuggable=value), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'android-artifacts').mkdir()
                (root / 'android-artifacts/linscp-android-release.apk').write_bytes(b'fixture')
                adb = root / 'adb'
                adb.write_text('#!/bin/sh\ncase "$*" in\n'
                               '"shell getprop ro.debuggable") printf "%s" "$TEST_PROP";;\n'
                               '*) echo fixture-environment;;\nesac\n')
                adb.chmod(0o755)
                result = subprocess.run(['bash', '-c', prefix], cwd=root,
                                        env=dict(os.environ, PATH=tmp+os.pathsep+os.environ['PATH'],
                                                 TEST_PROP=value, LINSCP_REQUIRE_USER_BUILD='1'),
                                        text=True, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIn('sha256 ', result.stdout)
                self.assertIn('fingerprint fixture-environment', result.stdout)
                if expected:
                    self.assertIn('refusing an invalid test environment', result.stderr)

    def test_release_socket_verdicts_execute_against_device_fixtures(self):
        # Execute the whole shell check, not a copied decision expression.
        # adb and listener checks are fixtures, so these assert control flow,
        # never actual Android socket ownership or release security.
        cases = [
            ('user-no-socket', '0', False, False, False, 0),
            ('user-own-socket', '0', True, False, False, 1),
            ('user-own-and-foreign', '0', True, True, False, 1),
            ('debug-own-only', '1', True, False, False, 1),
            ('debug-confounded', '1', True, True, False, 0),
            ('stale-row', '0', True, False, True, 1),
        ]
        for name, prop, own, foreign, survives, expected in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'android-artifacts').mkdir()
                (root / 'android-artifacts/linscp-android-release.apk').write_bytes(b'fixture')
                tools = root / 'tools'
                tools.mkdir()
                (tools / 'android_application_id.py').write_text('print("com.example.fixture")')
                (tools / 'check_android_listeners.py').write_text('raise SystemExit(0)')
                adb = root / 'adb'
                adb.write_text('''#!/bin/sh
case "$*" in
  "shell getprop ro.debuggable") printf '%s' "$TEST_PROP";;
  "shell getprop ro.build.fingerprint") echo fixture;;
  "shell pidof com.example.fixture") echo 1234;;
  "shell cmd package list packages --user 0") echo package:com.example.fixture;;
  "shell dumpsys package com.example.fixture") echo ' dataDir=/data/user/0/com.example.fixture';;
  "shell run-as com.example.fixture pwd") exit 1;;
  "shell am force-stop com.example.fixture") touch stopped;;
  "shell cat /proc/net/unix")
    if [ "$TEST_OWN" = 1 ] && { [ ! -f stopped ] || [ "$TEST_SURVIVES" = 1 ]; }; then
      echo '0: 00000002 00000000 00010000 0001 01 111 @webview_devtools_remote_1234'
    fi
    if [ "$TEST_FOREIGN" = 1 ]; then
      echo '0: 00000002 00000000 00010000 0001 01 222 @webview_devtools_remote_5678'
    fi;;
esac
exit 0
''')
                adb.chmod(0o755)
                sleep = root / 'sleep'
                sleep.write_text('#!/bin/sh\nexit 0\n')
                sleep.chmod(0o755)
                result = subprocess.run(
                    ['bash', str(ROOT / 'tools/android_release_launch_check.sh')], cwd=root,
                    env=dict(os.environ, PATH=tmp+os.pathsep+os.environ['PATH'],
                             TEST_PROP=prop, TEST_OWN=str(int(own)),
                             TEST_FOREIGN=str(int(foreign)), TEST_SURVIVES=str(int(survives)),
                             LINSCP_REQUIRE_USER_BUILD='0'),
                    text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, expected, result.stdout+result.stderr)
                if own:
                    self.assertTrue((root / 'stopped').exists())
                if name == 'debug-own-only':
                    self.assertIn('artifact-only cause remains unproven', result.stderr)
                if name == 'stale-row':
                    self.assertIn('SURVIVED force-stopping', result.stderr)

    def test_independent_job_uses_uploaded_artifact_even_after_producer_failure(self):
        workflow = (ROOT / '.github/workflows/android-build.yml').read_text()
        job = workflow.split('  user-build:\n', 1)[1]
        self.assertIn('always() && !cancelled()', job)
        self.assertIn("needs.build.outputs.release-artifact-id != ''", job)
        self.assertIn('artifact-ids: ${{ needs.build.outputs.release-artifact-id }}', job)
        self.assertIn('LINSCP_REQUIRE_USER_BUILD=1 run_with_retry', job)
        self.assertIn('target: google_apis_playstore', job)
        self.assertIn('release-artifact-id: ${{ steps.release-apk.outputs.artifact-id }}', workflow)
        self.assertIn('id: release-apk', workflow)
        self.assertNotIn('tauri -- android build', job)

    def test_nested_smoke_stops_at_first_failure(self):
        workflow = (ROOT / '.github/workflows/android-build.yml').read_text()
        self.assertEqual(workflow.count('"Android emulator smoke" bash -ec'), 2)
        self.assertNotIn('"Android emulator smoke" bash -c ', workflow)


if __name__ == '__main__':
    unittest.main()
