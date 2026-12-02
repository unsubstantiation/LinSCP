"""Chooser retries must select a file, not merely dismiss the dialogue."""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from native_chooser import select_existing_file


class NativeChooserTests(unittest.TestCase):
    def run_selection(self, path, failures):
        self.events = []

        def wait():
            self.events.append('wait')
            if self.events.count('wait') <= failures:
                raise RuntimeError('timeout with diagnostic dump')

        return select_existing_file(
            path, open_chooser=lambda: self.events.append('open'),
            enter_path=lambda value: self.events.append(value), wait_closed=wait,
            dismiss=lambda: self.events.append('dismiss'),
            notice=lambda message: self.events.append('notice'))

    def test_success_enters_canonical_existing_file(self):
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root) / 'backup with spaces.lscpbak'
            target.touch()
            link = pathlib.Path(root) / 'alias'
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest('symlinks unavailable')
            self.assertEqual(self.run_selection(link, 0), target.resolve())
            self.assertEqual(self.events, ['open', str(target.resolve()), 'wait'])

    def test_timeout_reopens_and_reenters_instead_of_only_cancelling(self):
        with tempfile.NamedTemporaryFile() as target:
            self.run_selection(target.name, 1)
            self.assertEqual(self.events, ['open', str(pathlib.Path(target.name).resolve()),
                                          'wait', 'notice', 'dismiss', 'open',
                                          str(pathlib.Path(target.name).resolve()), 'wait'])

    def test_second_failure_is_not_absorbed(self):
        with tempfile.NamedTemporaryFile() as target:
            with self.assertRaisesRegex(RuntimeError, 'diagnostic dump'):
                self.run_selection(target.name, 2)
            self.assertEqual(self.events.count('open'), 2)
            self.assertEqual(self.events.count('notice'), 1)

    def test_missing_or_directory_target_never_opens_chooser(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(FileNotFoundError):
                self.run_selection(pathlib.Path(root) / 'absent', 0)
            self.assertEqual(self.events, [])
            with self.assertRaisesRegex(RuntimeError, 'regular file'):
                self.run_selection(root, 0)
            self.assertEqual(self.events, [])


if __name__ == '__main__':
    unittest.main()
