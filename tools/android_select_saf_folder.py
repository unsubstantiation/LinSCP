#!/usr/bin/env python3
"""Choose the smoke fixture using the emulator's real Android DocumentsUI.

This is intentionally for a disposable, English-language emulator only. It
uses accessibility bounds from uiautomator, never hard-coded screen pixels.

Giving up is a report, not just an exit status. The step this runs in failed
once with every picker assertion already passed and the only output being one
dialog's coordinates five times over, which says nothing about what was being
waited for, so the last screen is named, the phase the driver never got past is
named, and any dialog it could not answer is named as the thing that ended the
run.
"""
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET


def adb(*args, timeout=30):
    return subprocess.run(['adb', *args], check=True, capture_output=True, text=True, timeout=timeout).stdout


def dump():
    adb('shell', 'uiautomator', 'dump', '/sdcard/sshboss-ui.xml')
    return adb('exec-out', 'cat', '/sdcard/sshboss-ui.xml')


def click(node):
    match = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.get('bounds', ''))
    if not match:
        raise RuntimeError('Picker control has invalid bounds')
    x1, y1, x2, y2 = map(int, match.groups())
    adb('shell', 'input', 'tap', str((x1 + x2) // 2), str((y1 + y2) // 2))


def open_directory(node):
    # Tap the text within the directory's clickable card.
    click(node)


# Android words an application-not-responding dialog as "<something> isn't
# responding". Which something it is changes with what froze - the system, the
# launcher, the picker - and a driver that only recognizes one of them spends its
# whole retry budget looking at a dialog it could have answered.
ANR_TEXT = "isn't responding"

# Two budgets, because they measure two different things. A picker poll is a
# chance for DocumentsUI to show the next screen; an ANR answer is the driver
# getting an already-broken emulator out of the way. One budget for both is what
# the Android job failed with: a launcher ANR that kept reappearing spent all 45
# polls answering it, the picker was never reached, and the report could only
# describe a dialog it had answered ninety times. Answering a dialog is not the
# picker failing to arrive.
PICKER_POLLS = 45
ANR_ANSWERS = 90


def anr_dialog(nodes):
    """The ANR dialog on screen, if any, as (its label, its node)."""
    for node in nodes:
        label = node.get('text') or node.get('content-desc') or ''
        if label.endswith(ANR_TEXT):
            return label, node
    return None, None


def wanted_next(visited_folder, used):
    """Which of the four screens the driver is still waiting for."""
    if not visited_folder:
        return ("the route to the fixture folder: 'SSHBoss-Ungranted-Smoke', or"
                " 'Documents', or 'Internal storage', or the navigation drawer")
    if not used:
        return "an enabled 'Use this folder'"
    return "'Allow', which is what grants the fixture folder"


def describe_screen(entries):
    """One line per labelled control, because a log reader cannot parse tuples."""
    if not entries:
        return ['    (nothing on that screen had a label at all)']
    # A dialog's title carries no bounds, and 'at None' reads like a bug.
    return [f'    {text}' + (f' at {bounds}' if bounds else '') for text, bounds in entries]


def trailing_repeats(history):
    """How many times the last screen had already been seen, unchanged."""
    if not history:
        return 0
    repeats = 1
    for earlier in reversed(history[:-1]):
        if earlier != history[-1]:
            break
        repeats += 1
    return repeats


def main():
    visited_folder = False
    used = False
    last = ''
    history = []
    system_waits = 0
    other_anr = {}
    unanswerable = None
    screens = 0
    polls = 0
    answers = 0
    gave_up_on_dialog = None
    started = time.monotonic()
    while polls < PICKER_POLLS:
        time.sleep(1)
        try:
            last = dump()
            root = ET.fromstring(last)
        except (subprocess.SubprocessError, ET.ParseError):
            # A dump that failed is a poll the picker did not get to use, so it
            # counts against the picker's budget rather than looping forever.
            polls += 1
            continue
        nodes = list(root.iter('node'))
        screens += 1
        history.append([(n.get('text') or n.get('content-desc'), n.get('bounds')) for n in nodes if n.get('text') or n.get('content-desc')])
        def matching(*labels):
            return next((n for n in nodes if n.get('text') in labels or n.get('content-desc') in labels), None)
        # Slow CI emulators may show an ANR dialog over DocumentsUI, and it can
        # reappear after each dismissal while the system catches up. Waiting is
        # the only answer that preserves the state under test - killing a process
        # would destroy it, and 'Close app' is the launcher's or the picker's - so
        # keep answering it for as long as the overall retry bound allows. The
        # bound is what still fails a permanently unresponsive emulator, and the
        # counts say how much of the window each dialog consumed.
        label, _dialog = anr_dialog(nodes)
        if label is not None:
            wait = matching('Wait', 'WAIT')
            if wait is not None and answers < ANR_ANSWERS:
                click(wait)
                answers += 1
                if label == "Process system isn't responding":
                    system_waits += 1
                else:
                    other_anr[label] = other_anr.get(label, 0) + 1
                continue
            if wait is not None:
                # The answers ran out. That is not the picker's failure and it is
                # not "no Wait button" either: the emulator stayed unresponsive
                # through every answer the driver was willing to give it.
                gave_up_on_dialog = (label, answers)
                break
            # A dialog with no Wait button is not something this driver can
            # answer, and it is worth saying so instead of polling it 45 times.
            unanswerable = (label, [n.get('text') or n.get('content-desc') for n in nodes
                                    if n.get('text') or n.get('content-desc')])
        if used:
            allow = matching('Allow', 'ALLOW')
            if allow is not None:
                click(allow)
                print('Granted fixture folder via Android DocumentsUI')
                return
        if visited_folder:
            use = matching('Use this folder', 'USE THIS FOLDER')
            if use is not None and use.get('enabled') == 'true':
                click(use)
                used = True
                continue
        folder = matching('SSHBoss-Ungranted-Smoke')
        if folder is not None:
            open_directory(folder)
            visited_folder = True
            continue
        docs = matching('Documents')
        if docs is not None:
            open_directory(docs)
            continue
        storage = matching('Internal storage', 'sdk_gphone64_x86_64', 'sdk_gphone64_arm64')
        if storage is not None:
            click(storage)
            continue
        menu = matching('Show roots', 'Open navigation drawer', 'Browse')
        if menu is not None:
            click(menu)
            continue
        polls += 1
    waited = time.monotonic() - started
    print(f'Could not select the test SAF folder: {polls} picker screens'
          f'{f" ({screens} dumps)" if screens != polls else ""} in {waited:.0f}s,'
          f' still waiting for {wanted_next(visited_folder, used)}.', file=sys.stderr)
    print(f'  reached: {"the fixture folder" if visited_folder else "the picker root"}'
          f'{" and confirmed the folder" if used else ""}', file=sys.stderr)
    if system_waits or other_anr:
        answered = [f'{system_waits} system ANR'] if system_waits else []
        answered += [f'{count} x {label}' for label, count in sorted(other_anr.items())]
        print(f'  answered with Wait: {", ".join(answered)}', file=sys.stderr)
    if gave_up_on_dialog is not None:
        label, answered = gave_up_on_dialog
        print(f"  the emulator was still showing '{label}' after {answered} answers"
              ' with Wait, so it was the emulator that ended the run, not the'
              ' picker: this driver never taps Close app', file=sys.stderr)
    if unanswerable is not None:
        label, buttons = unanswerable
        print(f'  the screen is showing \'{label}\' with {buttons}, which this driver'
              ' has no answer for: it taps Wait and never Close app, so an emulator'
              ' that stops offering Wait ends the run rather than the picker',
              file=sys.stderr)
    repeats = trailing_repeats(history)
    if repeats > 1:
        print(f'  the last screen had already been seen {repeats} times unchanged,'
              ' so nothing was arriving', file=sys.stderr)
    print('  the last screen showed:', file=sys.stderr)
    for line in describe_screen(history[-1] if history else []):
        print(line, file=sys.stderr)
    raise SystemExit(1)


if __name__ == '__main__':
    main()
