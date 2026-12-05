"""Regression coverage for the disposable-emulator DocumentsUI driver."""
import contextlib
import importlib.util
import io
import pathlib
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('android_select_saf_folder', ROOT / 'tools/android_select_saf_folder.py')
picker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(picker)


def screen(label, enabled='true'):
    # Accessibility text controls are often leaves. bool(Element) is false for
    # leaf nodes even though the control exists and can be tapped.
    return f'<hierarchy><node text="{label}" enabled="{enabled}" bounds="[0,0][100,100]" /></hierarchy>'


def anr(what, buttons=('Wait',)):
    """An application-not-responding dialog, as the emulator's launcher words it."""
    nodes = ''.join(f'<node text="{label}" bounds="[40,246][280,292]" />' for label in buttons)
    return f'<hierarchy><node text="{what} isn\'t responding" />{nodes}</hierarchy>'


def then_stuck(*screens):
    """Each screen once, then the last of them for as long as the driver polls."""
    queue = list(screens)

    def dump():
        return queue.pop(0) if len(queue) > 1 else queue[0]
    return dump


class AndroidSafPickerTests(unittest.TestCase):
    def test_navigates_leaf_controls_and_accepts_uppercase_confirmation(self):
        screens = [screen('Documents'), screen('SSHBoss-Ungranted-Smoke'),
                   screen('USE THIS FOLDER'), screen('ALLOW')]
        selected = []
        with patch.object(picker, 'dump', side_effect=screens), \
             patch.object(picker.time, 'sleep'), \
             patch.object(picker, 'click', side_effect=lambda node: selected.append(node.get('text'))):
            picker.main()
        self.assertEqual(selected, ['Documents', 'SSHBoss-Ungranted-Smoke', 'USE THIS FOLDER', 'ALLOW'])

    def test_waits_for_transient_android_system_anr_before_navigating(self):
        anr = ("<hierarchy><node text=\"Process system isn't responding\" />"
               '<node text="Wait" bounds="[0,0][100,100]" /></hierarchy>')
        screens = [anr, screen('Documents'), screen('SSHBoss-Ungranted-Smoke'),
                   screen('USE THIS FOLDER'), screen('ALLOW')]
        selected = []
        with patch.object(picker, 'dump', side_effect=screens), \
             patch.object(picker.time, 'sleep'), \
             patch.object(picker, 'click', side_effect=lambda node: selected.append(node.get('text'))):
            picker.main()
        self.assertEqual(selected, ['Wait', 'Documents', 'SSHBoss-Ungranted-Smoke', 'USE THIS FOLDER', 'ALLOW'])


    def give_up(self, dump, clicks=None):
        """Run the driver to its retry bound and return what it reported.

        `dump` is one screen to show forever, or a callable that decides per poll.
        A bare string has to be wrapped before `mock` sees it: `mock` would
        iterate it character by character, and a parse error on each of those
        looks exactly like a driver that never ran at all.
        """
        selected = clicks if clicks is not None else []
        if isinstance(dump, str):
            # Bound to a name of its own: a lambda closing over `dump` would
            # return itself, because `dump` is the lambda by the time it runs.
            only = dump
            dump = lambda: only
        report = io.StringIO()
        with patch.object(picker, 'dump', side_effect=dump), \
             patch.object(picker.time, 'sleep'), \
             patch.object(picker, 'click', side_effect=lambda node: selected.append(node.get('text'))), \
             contextlib.redirect_stderr(report), \
             self.assertRaises(SystemExit):
            picker.main()
        return report.getvalue(), selected

    def test_giving_up_names_the_screen_that_never_arrived(self):
        # This is the shape the Android job actually failed with: every picker
        # assertion had passed, and the step's only output was one dialog's
        # coordinates, five times. The launcher's ANR is not the system's, and a
        # driver that recognized only the system's would poll this to its bound.
        report, selected = self.give_up(anr('Pixel Launcher'))
        self.assertIn("still waiting for the route to the fixture folder", report)
        self.assertIn("'SSHBoss-Ungranted-Smoke'", report)
        # It answers the dialog rather than staring at it, and says whose it was.
        self.assertEqual(set(selected), {'Wait'})
        self.assertIn("Pixel Launcher isn't responding", report)
        self.assertIn('answered with Wait:', report)
        self.assertIn("x Pixel Launcher isn't responding", report)
        # And it says that nothing was arriving, which is the fact the repeated
        # dump used to imply by repeating itself.
        self.assertIn('already been seen', report)
        self.assertIn('the last screen showed', report)
        # Answering a dialog is not a picker screen: the dialog got its own
        # budget, so the picker never spent one.
        self.assertIn('0 picker screens (', report)
        self.assertIn("still showing 'Pixel Launcher isn't responding' after 90 answers", report)

    def test_a_launcher_anr_that_outlasts_the_picker_budget_does_not_spend_it(self):
        # The Android job's red: a launcher ANR that kept reappearing answered
        # itself out of the picker's 45 polls, so DocumentsUI was never reached
        # and the run failed with a dialog it had answered every time. The
        # dialogs are bounded separately now, which is what makes this pass.
        screens = [anr('Pixel Launcher')] * 60 + [
            screen('Documents'), screen('SSHBoss-Ungranted-Smoke'),
            screen('USE THIS FOLDER'), screen('ALLOW')]
        selected = []
        with patch.object(picker, 'dump', side_effect=screens), \
             patch.object(picker.time, 'sleep'), \
             patch.object(picker, 'click', side_effect=lambda node: selected.append(node.get('text'))):
            picker.main()
        self.assertEqual(selected.count('Wait'), 60)
        self.assertEqual(selected[-4:], ['Documents', 'SSHBoss-Ungranted-Smoke', 'USE THIS FOLDER', 'ALLOW'])

    def test_answering_dialogs_forever_is_still_bounded(self):
        # The budget that replaced the shared one is still a budget: an emulator
        # that never recovers ends the run instead of polling until the step's
        # timeout kills it with no report.
        report, selected = self.give_up(anr('Pixel Launcher'))
        self.assertEqual(len(selected), picker.ANR_ANSWERS)
        self.assertIn('it was the emulator that ended the run, not the picker', report)

    def test_a_dialog_with_no_wait_button_is_named_as_what_ended_the_run(self):
        report, selected = self.give_up(anr('Pixel Launcher', buttons=('Close app',)))
        self.assertEqual(selected, [], 'Close app kills the launcher; it is never tapped')
        self.assertIn('which this driver has no answer for', report)
        self.assertIn('Close app', report)
        self.assertIn("still waiting for the route to the fixture folder", report)

    def test_giving_up_after_the_folder_names_the_confirmation_it_never_got(self):
        # A disabled 'Use this folder' is the picker's own way of saying the
        # folder is not usable yet, and it is a different failure from never
        # having found the folder at all.
        report, selected = self.give_up(then_stuck(
            screen('Documents'), screen('SSHBoss-Ungranted-Smoke'),
            screen('USE THIS FOLDER', enabled='false')))
        self.assertEqual(selected, ['Documents', 'SSHBoss-Ungranted-Smoke'])
        self.assertIn("still waiting for an enabled 'Use this folder'", report)
        self.assertIn('reached: the fixture folder', report)

    def test_giving_up_after_confirming_names_the_grant_it_never_got(self):
        report, selected = self.give_up(then_stuck(
            screen('Documents'), screen('SSHBoss-Ungranted-Smoke'),
            screen('USE THIS FOLDER'), screen('Something else entirely')))
        self.assertEqual(selected, ['Documents', 'SSHBoss-Ungranted-Smoke', 'USE THIS FOLDER'])
        self.assertIn("still waiting for 'Allow', which is what grants the fixture folder", report)
        self.assertIn('and confirmed the folder', report)

    def test_the_system_anr_is_counted_separately_from_any_other(self):
        # The count that was already reported keeps its meaning: how much of the
        # window the system's own dialog consumed.
        report, selected = self.give_up(then_stuck(anr('Process system'), anr('Pixel Launcher')))
        self.assertEqual(set(selected), {'Wait'})
        # One system dialog, then the launcher's for the rest of the budget: the
        # two are counted apart, and the launcher's is named rather than lumped in.
        self.assertIn('answered with Wait: 1 system ANR', report)
        self.assertIn("x Pixel Launcher isn't responding", report)


if __name__ == '__main__':
    unittest.main()
