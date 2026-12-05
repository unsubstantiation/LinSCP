#!/usr/bin/env python3
"""Emulator CI commands; the emulator action executes each input line separately."""
import os
import shlex
import subprocess
import sys
from pathlib import Path


def run_with_retry(label, commands, *, env=None, run=subprocess.run):
    """Retry a sequence once, stopping each attempt at its first failure."""
    for attempt in (1, 2):
        print(f'attempt {attempt}: {label}', flush=True)
        for command in commands:
            print('command: ' + shlex.join(command), flush=True)
            result = run(command, env=env)
            if result.returncode:
                print(f'::notice title=Emulator CI::{label}: attempt {attempt} '
                      f'failed with exit {result.returncode}: {shlex.join(command)}', flush=True)
                break
        else:
            return 0
        if attempt == 1:
            print(f'::notice title=Emulator CI::retrying {label} once; '
                  'first-attempt output retained above', flush=True)
    return result.returncode


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in ('smoke', 'release', 'user-release'):
        print('Usage: android_emulator_ci.py smoke|release|user-release', file=sys.stderr)
        return 2
    mode = args[0]
    env = dict(os.environ)
    prefix = [sys.executable, 'tools/run_cargo_ci.py', 'bash']
    if mode == 'smoke':
        # Read the ID without spawning an untracked command in the action input.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from android_application_id import application_id
        application = application_id()
        commands = [prefix + ['tools/android_emulator_smoke.sh'],
                    ['adb', 'shell', 'pm', 'clear', application],
                    ['env', 'SSHBOSS_BACKUP_ONLY=1'] + prefix + ['tools/android_emulator_smoke.sh']]
        return run_with_retry('Android emulator smoke', commands, env=env)
    if mode == 'user-release':
        env['SSHBOSS_REQUIRE_USER_BUILD'] = '1'
    return run_with_retry('release launch check' + (' on a user build' if mode == 'user-release' else ''),
                          [prefix + ['tools/android_release_launch_check.sh']], env=env)


if __name__ == '__main__':
    sys.exit(main())
