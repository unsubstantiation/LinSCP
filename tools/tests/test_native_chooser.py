"""Chooser retries must select a file, not merely dismiss the dialogue."""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from native_chooser import select_existing_file, enter_verified_path, focused_location_entry, location_diagnostics, wait_for_location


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
            target = pathlib.Path(root) / 'backup with spaces.sshbossbak'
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

    def test_verified_entry_observes_focus_and_value_before_acceptance(self):
        events = []
        widget = object()
        path = '/fixture/backup with spaces.sshbossbak'
        def wait():
            events.append('wait-location')
            return widget
        def write(obj, value):
            self.assertIs(obj, widget)
            self.assertEqual(value, path)
            events.append('set')
            return True
        def read(obj):
            self.assertIs(obj, widget)
            events.append('read')
            return path
        enter_verified_path(path,
            focus_chooser=lambda: events.append('focus'),
            reveal_location=lambda: events.append('reveal'), wait_location=wait,
            set_location=write, read_location=read, accept=lambda: events.append('accept'))
        self.assertEqual(events, ['focus', 'reveal', 'wait-location', 'set', 'read', 'accept'])

    def test_verified_entry_never_accepts_missing_refused_or_mismatched_input(self):
        for missing, writable, actual in [(True, True, '/backup'), (False, False, '/backup'),
                                           (False, True, '/wrong')]:
            with self.subTest(missing=missing, writable=writable, actual=actual):
                accepted = []
                with self.assertRaisesRegex(RuntimeError, 'chooser location widget'):
                    enter_verified_path('/backup', focus_chooser=lambda: None,
                        reveal_location=lambda: None, wait_location=lambda: None if missing else object(),
                        set_location=lambda obj, value: writable, read_location=lambda obj: actual,
                        accept=lambda: accepted.append(True))
                self.assertEqual(accepted, [])

    def test_failed_verified_entry_retries_full_selection_without_accepting_wrong_path(self):
        with tempfile.NamedTemporaryFile() as target:
            expected = str(pathlib.Path(target.name).resolve())
            events = []
            reads = iter(['/wrong', expected])
            def enter(value):
                enter_verified_path(value, focus_chooser=lambda: events.append('focus'),
                    reveal_location=lambda: events.append('reveal'), wait_location=lambda: object(),
                    set_location=lambda obj, text: True, read_location=lambda obj: next(reads),
                    accept=lambda: events.append('accept'))
            selected = select_existing_file(target.name,
                open_chooser=lambda: events.append('open'), enter_path=enter,
                wait_closed=lambda: events.append('closed'), dismiss=lambda: events.append('dismiss'),
                notice=lambda message: events.append('notice'))
            self.assertEqual(selected, pathlib.Path(expected))
            self.assertEqual(events, ['open', 'focus', 'reveal', 'notice', 'dismiss',
                                      'open', 'focus', 'reveal', 'accept', 'closed'])

    def test_location_selector_rejects_unrelated_stale_and_ambiguous_fields(self):
        class Node:
            def __init__(self, name='Location:', role='entry', focused=True, editable=True, stale=False):
                self.name, self.role = name, role
                self.focused, self.editable, self.stale = focused, editable, stale
                self.queries = 0
            def getRoleName(self):
                if self.stale:
                    raise RuntimeError('defunct node')
                return self.role
            def getState(self):
                return self
            def contains(self, state):
                self.asserted_state = state
                return self.focused
            def queryEditableText(self):
                self.queries += 1
                if not self.editable:
                    raise RuntimeError('not editable')
                return self

        password = Node(role='password text')
        search = Node(name='Search')
        unfocused = Node(focused=False)
        stale = Node(stale=True)
        readonly = Node(editable=False)
        distractors = [password, search, unfocused, stale, readonly]
        self.assertIsNone(focused_location_entry(distractors, 'focused'))
        for obj in [password, search, unfocused, stale]:
            self.assertEqual(obj.queries, 0)
        for name in ['Location', 'Location:', ' Location: ']:
            with self.subTest(name=name):
                valid = Node(name=name, role='text')
                self.assertIs(focused_location_entry(iter(distractors + [valid]), 'focused'), valid)
                self.assertEqual(valid.asserted_state, 'focused')
        self.assertIsNone(focused_location_entry([Node(), Node()], 'focused'))
        # Actual GTK CI shape: the Ctrl+L input has role text and no name.
        unnamed = Node(name='', role='text')
        self.assertIs(focused_location_entry([unnamed], 'focused'), unnamed)
        self.assertIsNone(focused_location_entry([Node(), unnamed], 'focused'))
        self.assertIsNone(focused_location_entry([unnamed, Node(name='', role='text')], 'focused'))
        for invalid in [Node(name='', role='entry'), Node(name='', role='password text'),
                        Node(name='', role='text', focused=False),
                        Node(name='', role='text', editable=False), Node(name='Search', role='text')]:
            self.assertIsNone(focused_location_entry([invalid], 'focused'))
        self.assertIsNone(focused_location_entry([], 'focused'))

    def test_location_diagnostics_are_bounded_and_do_not_disclose_values_or_names(self):
        class Node:
            name = '/private/backup-secret.sshbossbak'
            def __init__(self, role):
                self.role = role
                self.queried = False
            def getRoleName(self):
                return self.role
            def getState(self):
                return self
            def contains(self, state):
                return True
            def queryEditableText(self):
                self.queried = True
                return self
            def queryText(self):
                raise AssertionError('must not read text values')
        password, entry = Node('password text'), Node('autocomplete')
        lines = location_diagnostics([password, entry, entry], 'focused', limit=2)
        self.assertEqual(len(lines), 2)
        self.assertFalse(password.queried)
        self.assertTrue(entry.queried)
        self.assertNotIn('backup-secret', ' '.join(lines))
        self.assertIn('label=other', lines[1])
        self.assertIn('role=autocomplete', lines[1])
        self.assertEqual(location_diagnostics([entry], 'focused', limit=0), [])

    def test_location_wait_is_bounded_and_reports_only_supplied_metadata(self):
        now, sleeps, reports = [0.0], [], []
        def sleep(delay):
            sleeps.append(delay)
            now[0] += delay
        with self.assertRaisesRegex(RuntimeError, 'timeout: focused chooser location input'):
            wait_for_location(lambda: None, diagnostics=lambda: ['role=entry, label=other'],
                report=reports.append, timeout=0.5, interval=0.2,
                clock=lambda: now[0], sleep=sleep)
        self.assertEqual(reports, [['role=entry, label=other']])
        self.assertAlmostEqual(sum(sleeps), 0.5)
        self.assertEqual(len(sleeps), 3)

    def test_location_wait_returns_widget_without_dumping_on_success(self):
        widget = object()
        candidates = iter([None, widget])
        def unexpected(*args):
            self.fail('successful wait must not collect or report diagnostics')
        self.assertIs(wait_for_location(lambda: next(candidates), diagnostics=unexpected,
            report=unexpected, clock=lambda: 0, sleep=lambda delay: None), widget)
        for timeout, interval in [(0, 1), (1, 0), (-1, 1)]:
            with self.assertRaises(ValueError):
                wait_for_location(lambda: None, diagnostics=unexpected, report=unexpected,
                    timeout=timeout, interval=interval)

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
