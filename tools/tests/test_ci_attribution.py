"""Environment attribution guards; no device or native GUI is simulated here."""
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import zipfile
import unittest
from unittest.mock import patch
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import android_emulator_ci

ROOT = Path(__file__).resolve().parents[2]


class AttributionTests(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash') and Path('/bin/sh').is_file(),
                         'requires POSIX bash, /bin/sh and executable adb fixtures; not WSL launcher')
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
                (root / 'android-artifacts/sshboss-android-release.apk').write_bytes(b'fixture')
                adb = root / 'adb'
                adb.write_text('#!/bin/sh\ncase "$*" in\n'
                               '"shell getprop ro.debuggable") printf "%s" "$TEST_PROP";;\n'
                               '*) echo fixture-environment;;\nesac\n')
                adb.chmod(0o755)
                result = subprocess.run(['bash', '-c', prefix], cwd=root,
                                        env=dict(os.environ, PATH=tmp+os.pathsep+os.environ['PATH'],
                                                 TEST_PROP=value, SSHBOSS_REQUIRE_USER_BUILD='1'),
                                        text=True, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIn('sha256 ', result.stdout)
                self.assertIn('fingerprint fixture-environment', result.stdout)
                if expected:
                    self.assertIn('refusing an invalid test environment', result.stderr)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash') and Path('/bin/sh').is_file(),
                         'requires POSIX bash, /bin/sh and executable adb fixtures; not WSL launcher')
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
                (root / 'android-artifacts/sshboss-android-release.apk').write_bytes(b'fixture')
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
                             SSHBOSS_REQUIRE_USER_BUILD='0'),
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
        self.assertIn("needs.build.outputs.user-image-artifact-id != ''", job)
        self.assertIn('artifact-ids: ${{ needs.build.outputs.user-image-artifact-id }}', job)
        self.assertIn('python3 tools/android_emulator_ci.py user-release', job)
        self.assertIn('target: google_apis_playstore', job)
        self.assertIn('release-artifact-id: ${{ steps.release-apk.outputs.artifact-id }}', workflow)
        self.assertIn('user-image-artifact-id: ${{ steps.user-image-apk.outputs.artifact-id }}', workflow)
        envelope = workflow.split('      - name: Upload signed APK envelope for the user-image job', 1)[1].split('      - name:', 1)[0]
        self.assertIn('archive: true', envelope)
        self.assertIn('android-artifacts/sshboss-android-release.apk\n', envelope)
        self.assertIn('android-artifacts/sshboss-android-release.apk.sha256', envelope)
        self.assertIn('if-no-files-found: error', envelope)
        public = workflow.split('        id: release-apk', 1)[1].split('      - name:', 1)[0]
        self.assertIn('archive: false', public)
        self.assertNotIn('needs.build.outputs.release-artifact-id', job)
        self.assertLess(job.index('sha256sum --check'), job.index('python3 tools/android_emulator_ci.py user-release'))

        self.assertIn('id: release-apk', workflow)
        self.assertNotIn('tauri -- android build', job)

    @unittest.skipUnless(os.name == 'posix' and Path('/bin/sh').is_file(),
                         'requires POSIX /bin/sh and executable PATH fixtures')
    def test_action_inputs_execute_as_independent_sh_commands(self):
        # reactivecircus runs each nonempty input line as /bin/sh -c, NOT one
        # multiline shell program. A function/continued quote must fail here.
        workflow = (ROOT / '.github/workflows/android-build.yml').read_text()
        blocks = re.findall(r'          script: \|\n((?:            .*\n|\n)*)', workflow)
        self.assertEqual(len(blocks), 3)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            python = root / 'python3'
            python.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$COMMAND_LOG"\n')
            python.chmod(0o755)
            log = root / 'commands'
            for block in blocks:
                for line in block.splitlines():
                    if not line.strip():
                        continue
                    result = subprocess.run(['/bin/sh', '-c', line.strip()],
                                            env=dict(os.environ, PATH=tmp+os.pathsep+os.environ['PATH'],
                                                     COMMAND_LOG=str(log)),
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(log.read_text().splitlines(), [
                'tools/android_emulator_ci.py smoke',
                'tools/android_emulator_ci.py smoke',
                'tools/android_emulator_ci.py release',
                'tools/android_emulator_ci.py user-release'])

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash') and shutil.which('sha256sum'),
                         'requires POSIX bash and sha256sum for actual workflow shell commands')
    def test_signed_apk_envelope_preserves_bytes_and_rejects_corruption(self):
        workflow = (ROOT / '.github/workflows/android-build.yml').read_text()
        digest_command = workflow.split('      - name: Record signed APK digest for user-image handoff', 1)[1].split('        run: ', 1)[1].splitlines()[0]
        report = workflow.split('      - name: Report which artifact this run drives', 1)[1].split('        run: |\n', 1)[1].split('      - name:', 1)[0]
        report = '\n'.join(line[10:] for line in report.splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            producer = root / 'producer'
            producer.mkdir()
            apk = producer / 'sshboss-android-release.apk'
            # An APK is itself a ZIP; extracting it is not downloading its bytes.
            with zipfile.ZipFile(apk, 'w') as archive:
                archive.writestr('AndroidManifest.xml', b'fixture, not an installable APK')
            original = apk.read_bytes()
            subprocess.run(['bash', '-ec', digest_command], cwd=producer, check=True)
            envelope = root / 'envelope.zip'
            with zipfile.ZipFile(envelope, 'w') as archive:
                for path in producer.iterdir():
                    archive.write(path, path.name)
            consumer = root / 'consumer'
            destination = consumer / 'android-artifacts'
            destination.mkdir(parents=True)
            # Model the downloader's single ZIP extraction, not GitHub transport.
            with zipfile.ZipFile(envelope) as archive:
                archive.extractall(destination)
            self.assertEqual((destination / apk.name).read_bytes(), original)
            result = subprocess.run(['bash', '-ec', report], cwd=consumer, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('driving the signed job', result.stdout)
            (destination / apk.name).write_bytes(original + b'changed')
            result = subprocess.run(['bash', '-ec', report], cwd=consumer, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('driving the signed job', result.stdout)
            (destination / 'sshboss-android-release.apk.sha256').unlink()
            result = subprocess.run(['bash', '-ec', report], cwd=consumer, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('driving the signed job', result.stdout)

    def test_retry_stops_sequence_and_preserves_second_failure(self):
        calls = []
        def fail(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 7)
        with patch('builtins.print'):
            rc = android_emulator_ci.run_with_retry('fixture', [['first'], ['never']], run=fail)
        self.assertEqual(rc, 7)
        self.assertEqual(calls, [['first'], ['first']])

    def test_retry_restarts_whole_sequence_once(self):
        calls = []
        codes = iter([0, 8, 0, 0])
        def run(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, next(codes))
        with patch('builtins.print'):
            rc = android_emulator_ci.run_with_retry('fixture', [['first'], ['second']], run=run)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [['first'], ['second'], ['first'], ['second']])

    def test_wrapper_modes_keep_environment_and_command_order(self):
        for mode in ('smoke', 'release', 'user-release'):
            with self.subTest(mode=mode), patch.dict(os.environ, {}, clear=True):
                with patch.object(android_emulator_ci, 'run_with_retry', return_value=0) as run:
                    self.assertEqual(android_emulator_ci.main([mode]), 0)
                args, kwargs = run.call_args
                commands = args[1]
                if mode == 'smoke':
                    self.assertEqual(len(commands), 3)
                    self.assertEqual(commands[1][:4], ['adb', 'shell', 'pm', 'clear'])
                    self.assertEqual(commands[2][:2], ['env', 'SSHBOSS_BACKUP_ONLY=1'])
                else:
                    self.assertEqual(commands[0][-1], 'tools/android_release_launch_check.sh')
                self.assertEqual(kwargs['env'].get('SSHBOSS_REQUIRE_USER_BUILD'),
                                 '1' if mode == 'user-release' else None)


if __name__ == '__main__':
    unittest.main()
