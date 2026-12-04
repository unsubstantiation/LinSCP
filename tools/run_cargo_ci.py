#!/usr/bin/env python3
"""Run a Cargo command in CI and surface failures as GitHub Actions annotations."""
import os
import re
import subprocess
import sys

ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')


def main():
    cmd = sys.argv[1:]
    require_one_test = bool(cmd and cmd[0] == '--require-one-test')
    if require_one_test:
        cmd = cmd[1:]
    if not cmd:
        print('Usage: run_cargo_ci.py [--require-one-test] <command> [args...]', file=sys.stderr)
        return 2
    if require_one_test:
        separator = cmd.index('--') if '--' in cmd else len(cmd)
        cargo_args, harness_args = cmd[:separator], cmd[separator + 1:]
        lib_target = '--lib' in cargo_args and '--test' not in cargo_args
        integration_target = False
        if cargo_args.count('--test') == 1 and '--lib' not in cargo_args:
            index = cargo_args.index('--test')
            integration_target = index + 1 < len(cargo_args) and not cargo_args[index + 1].startswith('-')
        if not (cmd[:2] == ['cargo', 'test'] and '--exact' in harness_args
                and (lib_target or integration_target)):
            print('--require-one-test needs cargo test --lib or --test TARGET with an exact test filter', file=sys.stderr)
            return 2
    env = dict(os.environ)
    env['CARGO_TERM_COLOR'] = 'never'
    # On Windows, console commands like `npm` are .cmd shims that
    # CreateProcess cannot start directly; run them through the shell.
    proc = subprocess.run(cmd, text=True, capture_output=True, env=env, shell=(os.name == 'nt'))
    if proc.stdout:
        sys.stdout.write(proc.stdout)
        sys.stdout.flush()
    if proc.stderr:
        sys.stdout.write(proc.stderr)
        sys.stderr.flush()
    result = proc.returncode
    if require_one_test and result == 0:
        # A mistyped filter is success to Cargo, but not to a focused CI gate.
        # Fail closed on missing/changed summary formats as well as zero tests.
        summaries = re.findall(r'^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;',
            ANSI_RE.sub('', proc.stdout or ''), re.MULTILINE)
        if summaries != [('1', '0', '0')]:
            print('::error title=Focused Rust test::Expected exactly one passed test and no ignored tests')
            result = 1
    if result != 0:
        combined = ANSI_RE.sub('', ((proc.stdout or '') + '\n' + (proc.stderr or '')).strip())
        chunk_size = 3800
        tail = combined[-(chunk_size * 9):]
        chunks = [tail[i:i + chunk_size] for i in range(0, len(tail), chunk_size)]
        label = ' '.join(cmd[:4])
        for idx, chunk in enumerate(chunks, start=1):
            escaped = (
                chunk.replace('%', '%25')
                .replace('\r', '%0D')
                .replace('\n', '%0A')
            )
            print(f'::error title={label} ({idx}/{len(chunks)})::{escaped}')
    return result


if __name__ == '__main__':
    sys.exit(main())
