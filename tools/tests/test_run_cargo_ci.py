"""Focused Rust gates must not pass when an exact test filter goes stale."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('run_cargo_ci', Path(__file__).resolve().parents[1] / 'run_cargo_ci.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class CargoCiTests(unittest.TestCase):
    def invoke(self, output='', returncode=0, args=None):
        args = args or ['--require-one-test', 'cargo', 'test', '--lib', 'fixture', '--', '--exact']
        stream = io.StringIO()
        with patch.object(runner.sys, 'argv', ['run_cargo_ci.py', *args]), \
                patch.object(runner.subprocess, 'run', return_value=subprocess.CompletedProcess([], returncode, output, '')) as run, \
                contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            result = runner.main()
        return result, stream.getvalue(), run

    def test_one_passed_test_is_required_and_option_is_not_forwarded(self):
        result, _, run = self.invoke('test result: ok. 1 passed; 0 failed; 0 ignored; 4 filtered out;\n')
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.args[0], ['cargo', 'test', '--lib', 'fixture', '--', '--exact'])

    def test_empty_ignored_multiple_and_unrecognized_summaries_fail_closed(self):
        for output in ['', 'test result: ok. 0 passed; 0 failed; 0 ignored;',
                       'test result: ok. 0 passed; 0 failed; 1 ignored;',
                       'test result: ok. 2 passed; 0 failed; 0 ignored;',
                       'test result: ok. 1 passed; 0 failed; 0 ignored;\n' * 2]:
            with self.subTest(output=output):
                result, text, _ = self.invoke(output)
                self.assertEqual(result, 1)
                self.assertIn('Expected exactly one passed test', text)

    def test_exact_integration_target_is_nonempty_and_forwarded(self):
        args = ['--require-one-test', 'cargo', 'test', '--test', 'integration', 'fixture', '--', '--exact']
        result, _, run = self.invoke('test result: ok. 1 passed; 0 failed; 0 ignored;\n', args=args)
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.args[0], args[1:])
        self.assertEqual(self.invoke('test result: ok. 0 passed; 0 failed; 0 ignored;\n', args=args)[0], 1)
        for target_args in [['--test'], ['--test', '--lib'], ['--test', 'a', '--test', 'b'],
                            ['--lib', '--test', 'a']]:
            result, _, run = self.invoke(args=['--require-one-test', 'cargo', 'test', *target_args, '--', '--exact'])
            self.assertEqual(result, 2)
            run.assert_not_called()

    def test_command_failures_keep_their_exit_code(self):
        result, text, _ = self.invoke('compilation failed', returncode=101)
        self.assertEqual(result, 101)
        self.assertIn('::error', text)

    def test_normal_commands_do_not_require_rust_summaries(self):
        result, _, _ = self.invoke('all done', args=['python3', '-V'])
        self.assertEqual(result, 0)

    def test_strict_mode_rejects_non_exact_or_non_lib_commands(self):
        for args in [['cargo', 'test'], ['cargo', 'test', '--lib'],
                     ['python3', '--lib', '--', '--exact']]:
            with self.subTest(args=args):
                result, _, run = self.invoke(args=['--require-one-test', *args])
                self.assertEqual(result, 2)
                run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
