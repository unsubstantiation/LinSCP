"""Regressions for tools/desktop_uri_smoke.sh.

The script claims three things about an installed prefix: the desktop's data
directory discovers its entry, the XDG database selects that entry for a
transfer scheme, and a URL delivered through each path ends in a visible window
owned by the prefix's own executable. None of that can be observed here - this
workspace has no Xvfb, no GIO and no xdg-utils - so these cases drive the real
script against stand-in tools the way test_android_pause_during_restore.py
drives the real watcher: what is proven is the script's own logic, its ordering
and its refusals, not GIO's behaviour on a runner.

Each stand-in models the documented contract of the tool it replaces:
update-desktop-database writes a mimeinfo.cache, xdg-mime writes and reads a
mimeapps.list, gio resolves the default entry and starts the executable its
Exec line names, xdotool reports a window only while that process lives, and
/proc/<pid>/exe is real - the prefix executable is a copy of a real binary, so
attribution is checked against the kernel rather than against a stub's word.
"""
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools' / 'desktop_uri_smoke.sh'

STUBS = {
    # xvfb-run's contract here is only "run the command on a display": drop the
    # -a and exec the rest, keeping stdin so the caller's heredoc arrives.
    'xvfb-run': '#!/bin/sh\nshift\nexec "$@"\n',
    'openbox': '#!/bin/sh\nexec sleep 300\n',
    'xprop': '#!/bin/sh\nexit 0\n',
    'desktop-file-validate': '''#!/bin/sh
[ "${STUB_VALIDATE_FAIL:-}" = 1 ] && { echo "stub: refused $1" >&2; exit 1; }
exit 0
''',
    'update-desktop-database': '''#!/bin/sh
dir=${1:?}
scheme=${STUB_CACHE_SCHEME:-x-scheme-handler/sftp}
printf '[MIME Cache]\\n%s=sshboss.desktop;\\n' "$scheme" > "$dir/mimeinfo.cache"
''',
    'xdg-mime': '''#!/bin/sh
list="$XDG_CONFIG_HOME/mimeapps.list"
case $1 in
  default)
    [ "${STUB_MIME_REFUSE:-}" = 1 ] && { echo "stub: refused" >&2; exit 1; }
    # Exiting 0 is not the same as writing the file, and a smoke that reads only
    # the exit status cannot tell the two apart.
    [ "${STUB_MIME_NO_LIST:-}" = 1 ] && exit 0
    printf '[Default Applications]\\n%s=%s\\n' "$3" "$2" > "$list"
    ;;
  query)
    if [ "${STUB_MIME_EMPTY:-}" = 1 ]; then exit 0; fi
    if [ -n "${STUB_MIME_SELECTED:-}" ]; then printf '%s\\n' "$STUB_MIME_SELECTED"; exit 0; fi
    [ -f "$list" ] || exit 1
    sed -n "s|^$3=||p" "$list"
    ;;
esac
''',
    # gio launch names an entry; gio open does not, and has to resolve the
    # scheme's default through the same database the script just wrote.
    'gio': '''#!/bin/sh
state=${STUB_STATE_DIR:?}
resolve() {
  entry=$1
  saved=$IFS
  IFS=:
  for dir in $XDG_DATA_DIRS; do
    if [ -f "$dir/applications/$entry" ]; then
      IFS=$saved
      sed -n 's/^Exec=//p' "$dir/applications/$entry"
      return 0
    fi
  done
  IFS=$saved
  return 1
}
# Real gio resolves a scheme through GLib's own database - the mimeapps.list the
# registration wrote - and not by asking xdg-mime, so the stub does the same. Its
# answer is what the smoke now asserts on, and it prints gio's own wording, curly
# quotes included, because the script parses that line.
default_for() {
  # Set-but-empty means "gio found no default", so the knob can drive that shape
  # too; -n would fall through to the list and answer sshboss.desktop instead.
  if [ -n "${STUB_GIO_DEFAULT+x}" ]; then printf '%s' "$STUB_GIO_DEFAULT"; return 0; fi
  sed -n "s|^$1=||p" "${XDG_CONFIG_HOME}/mimeapps.list" 2>/dev/null | head -n 1
}
case $1 in
  version) echo "stub gio 2.0"; exit 0 ;;
  mime)
    answer=$(default_for "$2")
    printf 'Default application for “%s”: %s\n' "$2" "$answer"
    echo "Registered applications:"
    if [ -n "$answer" ]; then printf '\t%s\n' "$answer"; fi
    # Only launch and open start anything. Falling through into the launch code
    # below would background a `sleep 300` that inherits this pipe's write end,
    # and a reader waiting for EOF then waits for the sleep instead of for gio.
    exit 0
    ;;
  launch)
    line=$(resolve "$(basename "$2")") || { echo "stub: no such entry" >&2; exit 1; }
    ;;
  open)
    scheme=x-scheme-handler/${2%%://*}
    default=$(default_for "$scheme")
    [ -n "$default" ] || { echo "stub: no default" >&2; exit 1; }
    line=$(resolve "$default") || { echo "stub: no such entry" >&2; exit 1; }
    ;;
  *) echo "stub: unsupported gio $1" >&2; exit 1 ;;
esac
exe=${STUB_LAUNCH_EXE:-$(printf '%s' "$line" | sed -e 's/^"//' -e 's/".*//')}
[ -x "$exe" ] || { echo "stub: $exe is not executable" >&2; exit 1; }
[ "${STUB_NO_WINDOW:-}" = 1 ] && { echo "stub: started nothing" >&2; exit 0; }
"$exe" 300 &
echo $! > "$state/pid"
''',
    'xdotool': '''#!/bin/sh
state=${STUB_STATE_DIR:?}
alive() {
  [ -f "$state/pid" ] || return 1
  pid=$(cat "$state/pid")
  kill -0 "$pid" 2>/dev/null || return 1
  printf '%s' "$pid"
}
case "$1 $2" in
  'search --onlyvisible')
    pid=$(alive) || exit 1
    echo 4242
    ;;
  'search --name')
    pid=$(alive) || { echo "stub: no windows"; exit 1; }
    echo "SSHBoss"
    ;;
  'getwindowpid '*)
    pid=$(alive) || exit 1
    echo "$pid"
    ;;
  *) echo "stub: unsupported xdotool $*" >&2; exit 1 ;;
esac
''',
}


@unittest.skipUnless(sys.platform.startswith('linux'),
                       'the smoke needs bash, /proc and a POSIX process model')
class DesktopUriSmokeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.root = root
        self.stub_dir = root / 'stub'
        self.stub_dir.mkdir()
        for name, body in STUBS.items():
            path = self.stub_dir / name
            path.write_text(body, encoding='utf-8')
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.state = root / 'state'
        self.state.mkdir()

    def prefix(self, executable=None, entry=None):
        """An installed prefix: a real executable and a generated entry."""
        prefix = self.root / 'prefix with spaces'
        (prefix / 'bin').mkdir(parents=True, exist_ok=True)
        (prefix / 'share' / 'applications').mkdir(parents=True, exist_ok=True)
        source = executable or '/bin/sleep'
        shutil.copy(source, prefix / 'bin' / 'sshboss-gui')
        os.chmod(prefix / 'bin' / 'sshboss-gui', 0o755)
        if entry is None:
            subprocess.run(
                ['python3', str(ROOT / 'tools' / 'install_desktop_entry.py'),
                 '--prefix', str(prefix), '--template', str(ROOT / 'debian' / 'sshboss.desktop')],
                check=True, capture_output=True, text=True)
        else:
            (prefix / 'share' / 'applications' / 'sshboss.desktop').write_text(entry, encoding='utf-8')
        return prefix

    def run_smoke(self, prefix, label='stub', env=None, budget=4):
        environment = dict(os.environ)
        environment['PATH'] = f'{self.stub_dir}:{environment["PATH"]}'
        environment['STUB_STATE_DIR'] = str(self.state)
        environment['SSHBOSS_URI_SMOKE_BUDGET'] = str(budget)
        environment['SSHBOSS_URI_SMOKE_WM_BUDGET'] = '2'
        environment.update(env or {})
        return subprocess.run(['bash', str(SCRIPT), str(prefix), label],
                              capture_output=True, text=True, timeout=180,
                              env=environment, cwd=str(self.root))

    def test_a_custom_prefix_is_discovered_selected_and_delivered(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, 'make')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('discovered and selected for x-scheme-handler/sftp', result.stdout)
        # Both deliveries, each attributed to the prefix's own executable.
        self.assertIn('the named entry delivered', result.stdout)
        self.assertIn("the database's selection delivered", result.stdout)
        self.assertEqual(result.stdout.count(str(prefix / 'bin' / 'sshboss-gui')), 2,
                         result.stdout)
        # The database the script insisted on is the one the stubs wrote.
        cache = prefix / 'share' / 'applications' / 'mimeinfo.cache'
        self.assertTrue(cache.is_file())
        self.assertIn('x-scheme-handler/sftp=sshboss.desktop;',
                      cache.read_text(encoding='utf-8'))

    def test_an_entry_that_relies_on_path_is_refused_before_any_launch(self):
        template = (ROOT / 'debian' / 'sshboss.desktop').read_text(encoding='utf-8')
        prefix = self.prefix(entry=template)  # Exec=sshboss-gui %u, TryExec=sshboss-gui
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Exec does not name the prefix executable', result.stderr)
        self.assertFalse((self.state / 'pid').exists(), 'nothing may be launched')

    def test_an_entry_that_cannot_take_a_url_is_refused(self):
        prefix = self.prefix()
        entry = prefix / 'share' / 'applications' / 'sshboss.desktop'
        entry.write_text(entry.read_text(encoding='utf-8').replace(' %u\n', '\n'),
                         encoding='utf-8')
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Exec takes no URL argument', result.stderr)

    def test_an_entry_that_does_not_advertise_the_scheme_is_refused(self):
        prefix = self.prefix()
        entry = prefix / 'share' / 'applications' / 'sshboss.desktop'
        entry.write_text(entry.read_text(encoding='utf-8').replace(
            'x-scheme-handler/sftp;', ''), encoding='utf-8')
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not advertise x-scheme-handler/sftp', result.stderr)

    def test_a_staging_path_leaked_into_exec_is_refused(self):
        prefix = self.prefix()
        entry = prefix / 'share' / 'applications' / 'sshboss.desktop'
        text = entry.read_text(encoding='utf-8')
        leaked = text.replace(str(prefix), f'{self.root}/debian/sshboss/usr')
        entry.write_text(leaked, encoding='utf-8')
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue('Exec leaked a packaging or staging path' in result.stderr
                        or 'Exec does not name the prefix executable' in result.stderr,
                        result.stderr)

    def test_a_database_that_selects_something_else_is_not_the_claim(self):
        """One witness disagreeing does not defeat the claim; the delivery path does.

        At 4629b65 the annotations showed `xdg-mime query default` answering ''
        while `$XDG_CONFIG_HOME/mimeapps.list` named sshboss.desktop and `gio mime`
        resolved it - and four commits had failed this step on that query alone,
        each one skipping the rest of the Debian job. The claim now rests on the
        file the desktop reads and on the resolver `gio open` actually uses, and
        xdg-mime's answer is reported beside them rather than being the verdict.
        """
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_MIME_SELECTED': 'other.desktop'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("xdg-mime query default answered 'other.desktop'", result.stdout)
        self.assertIn('names sshboss.desktop and gio resolves it', result.stdout)
        self.assertIn('discovered and selected for x-scheme-handler/sftp', result.stdout)
        # The run went on to deliver, which is the half those four runs skipped.
        self.assertTrue((self.state / 'pid').exists())

    def test_an_empty_query_is_reported_beside_the_facts_that_carried_the_claim(self):
        """The exact answer CI produced four commits running, now a notice."""
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_MIME_EMPTY': '1'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        notices = '\n'.join(line for line in result.stdout.splitlines()
                            if line.startswith('::notice::'))
        self.assertIn("xdg-mime query default answered ''", notices)
        self.assertIn('the delivery below goes through gio', notices)
        self.assertTrue((self.state / 'pid').exists())

    def test_a_resolver_that_names_another_entry_is_not_the_claim(self):
        """gio is the resolver both deliveries go through, so it carries the claim."""
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_GIO_DEFAULT': 'other.desktop'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the desktop resolved 'other.desktop' for x-scheme-handler/sftp",
                      result.stderr)
        self.assertFalse((self.state / 'pid').exists(),
                         'a wrong resolution must stop before any delivery')
        # And the causes reach an annotation, not only a log nobody can open.
        notices = '\n'.join(line for line in result.stdout.splitlines()
                            if line.startswith('::notice::'))
        self.assertIn('mimeapps.list: x-scheme-handler/sftp=sshboss.desktop', notices)
        self.assertIn('gio mime x-scheme-handler/sftp ->', notices)
        # The query's own answer is still evidence, just not the verdict - and
        # here it is the mirror image of what CI produced: xdg-mime says
        # sshboss.desktop while the resolver says something else, so the two
        # witnesses disagree in the other direction and the report has to show
        # both rather than only the one that carried the refusal.
        self.assertIn("xdg-mime query default x-scheme-handler/sftp -> 'sshboss.desktop'",
                      notices)
        self.assertIn('mimeinfo.cache', notices)
        self.assertIn('XDG_DATA_DIRS=', notices)

    def test_a_registration_that_exits_zero_without_writing_is_reported(self):
        """`xdg-mime default` returning 0 is not the same as it writing the file."""
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_MIME_NO_LIST': '1'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('accepted the registration but wrote no', result.stderr)
        self.assertIn('mimeapps.list', result.stderr)

    def test_a_resolver_that_answers_nothing_is_not_the_claim(self):
        """gio with no default at all is the shape CI's own query produced."""
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_GIO_DEFAULT': ''})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the desktop resolved '' for x-scheme-handler/sftp", result.stderr)
        self.assertFalse((self.state / 'pid').exists(),
                         'an unresolved scheme must stop before any delivery')

    def test_gio_is_required_before_anything_is_asserted_on_it(self):
        """What a case here cannot do is remove gio from the runner.

        This suite prepends its stubs to the real PATH, and a hosted Ubuntu runner
        has /usr/bin/gio from the GTK and glib dependencies whether or not it has
        xdg-mime or update-desktop-database - so deleting the stub gio proves
        nothing there, because the real one answers `command -v`. A case written
        that way passed in this workspace, which has no gio at all, and failed on
        the runner, where the step it ran in could not say which case had failed.
        The requirement is pinned as text instead, and the behaviour that matters
        is the case above: what the smoke does when gio has no answer.
        """
        script = SCRIPT.read_text(encoding='utf-8')
        self.assertIn('need gio', script)
        self.assertLess(script.index('need gio'), script.index('gio mime'),
                        'gio must be required before the claim rests on it')

    def test_a_refused_default_registration_is_reported(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_MIME_REFUSE': '1'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('refused to make sshboss.desktop the default', result.stderr)

    def test_a_cache_that_omits_the_scheme_is_reported(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_CACHE_SCHEME': 'x-scheme-handler/other'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not list sshboss.desktop for x-scheme-handler/sftp', result.stderr)

    def test_a_window_owned_by_another_executable_is_not_the_prefix_install(self):
        # The runner has a system install too; a name search would be satisfied
        # by it, and the claim would be unearned. Attribution has to refuse it.
        prefix = self.prefix()
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        shutil.copy('/bin/sleep', elsewhere / 'sshboss-gui')
        os.chmod(elsewhere / 'sshboss-gui', 0o755)
        result = self.run_smoke(prefix, env={'STUB_LAUNCH_EXE': str(elsewhere / 'sshboss-gui')})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('the window belongs to', result.stderr)
        self.assertIn('not the prefix executable', result.stderr)

    def test_a_window_that_never_appears_names_what_was_on_the_display(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_NO_WINDOW': '1'}, budget=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no SSHBoss window within 2 seconds', result.stderr)
        self.assertIn('no process from', result.stderr)

    def test_a_missing_desktop_tool_is_a_refusal_not_a_silent_pass(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_CACHE_SCHEME': 'x-scheme-handler/sftp'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # Removing the tool the discovery claim rests on has to stop the script.
        # This only means anything where the runner has no real one to fall
        # through to: the stubs are prepended to the inherited PATH, not
        # substituted for it, so a machine that installs desktop-file-utils
        # answers `command -v` anyway and the case would test that binary
        # instead. Say so rather than failing on somebody else's package set.
        if shutil.which('update-desktop-database'):
            self.skipTest('this machine has a real update-desktop-database, so '
                          'removing the stub does not remove the tool')
        (self.stub_dir / 'update-desktop-database').unlink()
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('update-desktop-database is not installed', result.stderr)

    def test_every_tool_the_smoke_requires_has_a_stub_of_its_own(self):
        """A required tool with no stub is answered by the runner's own binary.

        The stubs are prepended to the inherited PATH, so anything they do not
        cover resolves to whatever the machine happens to have installed - which
        makes these cases a test of the runner's package set rather than of this
        script. gio is the newest requirement and the one that decided the claim,
        so it is the one that must not be left to the environment.
        """
        script = SCRIPT.read_text(encoding='utf-8')
        needed = re.findall(r'^need (\S+)$', script, re.M)
        self.assertIn('gio', needed, 'the claim rests on gio, so gio is required')
        for tool in needed:
            self.assertIn(tool, STUBS, f'{tool} is required but has no stub')

    def test_the_debian_job_runs_the_ctest_entries_cmake_registers(self):
        """The entries a CMake user gets have to be the entries CI executes.

        `platform.cmake-linux` asked for this and nothing ran them: CMakeLists.txt
        registers `rust-tests` and `ui-tests`, and the Debian job configured and
        installed a CMake build without ever calling ctest.
        """
        cmake = (ROOT / 'CMakeLists.txt').read_text(encoding='utf-8')
        for name in ('rust-tests', 'ui-tests'):
            self.assertIn(f'add_test(NAME {name} ', cmake)
        workflow = (ROOT / '.github/workflows/debian-build.yml').read_text(encoding='utf-8')
        self.assertRegex(workflow, r'ctest --test-dir .*--output-on-failure',
                         'no Debian step runs the registered CTest entries')
        self.assertIn('cmake -S . -B "$build"', workflow)

    def test_the_debian_smokes_report_which_of_their_causes_happened(self):
        """A launch smoke that cannot say why it failed gets retried, not fixed.

        The native-window step discarded the application's exit status and
        searched for a window by name alone, so a crash, a refusal, a kill and a
        window manager that never started all printed the same sentence. These
        are the shapes that make the next failure diagnosable, pinned so they
        cannot quietly go back.
        """
        workflow = (ROOT / '.github/workflows/debian-build.yml').read_text(encoding='utf-8')
        self.assertIn('wait "$app" && status=0 || status=$?', workflow)
        self.assertIn('exited with status $status before opening a window', workflow)
        self.assertIn('xprop -root _NET_SUPPORTED', workflow)
        # And the facts have to be notices, not only log lines: at 4629b65 this
        # step failed with the one-line error, and the log holding the process
        # state, the window list, the memory and the application's own output is
        # on a blob host that a reader of the annotations cannot open.
        for fact in ('::notice::process $app:', '::notice::windows on the display:',
                     '::notice::viewable windows named SSHBoss and their pids:',
                     '::notice::memory:', '::notice::gui.log tail:'):
            self.assertIn(fact, workflow, f'{fact} never reaches an annotation')
        # A notice is one line, so the values are flattened and escaped.
        self.assertIn('sed "s/%/%25/g"', workflow)
        # At 7254497 the step failed through a path that emits no workflow
        # command at all, so the run's entire annotation was the generic
        # exit-code line: openbox, xvfb-run and the listener check after a window
        # did open all write into a log nobody reading annotations can open.
        self.assertIn("python3 tools/run_cargo_ci.py xvfb-run -a bash -euo pipefail -c '",
                      workflow, 'the native window smoke can still fail silently')
        # Both prefix installs deliver through the shared smoke rather than
        # naming the entry inline, so one implementation carries the claim.
        self.assertEqual(workflow.count('tools/desktop_uri_smoke.sh "$PREFIX_DIR"'), 2)
        self.assertNotIn('gio launch "$PREFIX_DIR/share/applications/sshboss.desktop"', workflow)

    def test_the_window_claim_asks_whose_window_it_is_and_whether_it_is_viewable(self):
        """A window list is not a verdict, and a name is not an owner.

        At 4629b65 this step reported that no SSHBoss window had opened while its
        own dump listed one, because the dump was taken with `search --name ""`,
        which applies neither the visibility nor the pid condition the poll
        applied, and printed names only. xdotool also combines its tests with OR
        unless `--all` is given (cmd_search.c sets require to SEARCH_ANY), so the
        old one-shot search was satisfied by any viewable window called SSHBoss
        whoever owned it - and the listener check that follows audits the
        application's pid, so the window has to be that pid's.
        """
        workflow = (ROOT / '.github/workflows/debian-build.yml').read_text(encoding='utf-8')
        self.assertNotIn('xdotool search --onlyvisible --pid "$app" --name', workflow,
                         'a search whose conditions xdotool ORs together is not a claim about this process')
        self.assertIn('xdotool search --all --onlyvisible --pid "$app"', workflow)
        self.assertIn('no viewable window belonged to sshboss-gui', workflow)
        # The titled window is chosen out of every window this process owns, not
        # taken as whatever id the search returned first: a stage that read only
        # the first would report "never took its title" for a window that was
        # never the claim.
        self.assertIn('windows=$(xdotool search --all --onlyvisible --pid "$app"', workflow)
        self.assertIn('SSHBoss*) window=$wid; break ;;', workflow)
        self.assertIn('if test -z "$windows"; then', workflow)
        # A window that is up but never took its title is a different failure
        # from no window, and the title is what says the page loaded.
        self.assertIn('it opened and never took its title', workflow)
        # The dump carries the three facts a reader needs to judge either
        # refusal: whose the window is, whether it is viewable, what it is named.
        for fact in ('xdotool getwindowpid', 'Map State', 'xdotool getwindowname'):
            self.assertIn(fact, workflow, f'the window dump omits {fact}')

    def test_the_wayland_smoke_is_a_script_that_names_its_own_cause(self):
        """Four `exit 1`s in one inline step are one indistinguishable failure.

        Weston dying, Weston never opening its socket, the application dying and
        the toplevel never configuring all reached the annotations as the
        runner's generic exit-code line, and the logs that separate them stayed
        in the job log. The step runs a script through the reporting wrapper now,
        so each refusal carries its own sentence and the wrapper carries whatever
        else the run printed.
        """
        script = ROOT / 'tools' / 'desktop_wayland_smoke.sh'
        self.assertTrue(script.exists(), 'the Wayland smoke has no script of its own')
        self.assertTrue(os.access(script, os.X_OK), 'the Wayland smoke is not executable')
        text = script.read_text(encoding='utf-8')
        for cause in ('::error::headless Weston exited before opening',
                      '::error::headless Weston never opened',
                      'exited with status $status before a Wayland toplevel was configured',
                      '::error::no configured and committed SSHBoss toplevel'):
            self.assertTrue(cause in text, f'{cause} never reaches an annotation')
        self.assertGreaterEqual(text.count('::error::'), 4,
                                'a refusal in this script is not an annotation')
        # The three requests that make a toplevel a window, counted so a timeout
        # says which of them never arrived.
        for request in ('set_title', 'ack_configure', 'wl_surface@[0-9]+\\.commit'):
            self.assertIn(request, text, f'the toplevel claim no longer looks for {request}')
        self.assertIn('wayland requests seen: set_title=$title ack_configure=$ack commit=$commit', text)
        workflow = (ROOT / '.github/workflows/debian-build.yml').read_text(encoding='utf-8')
        self.assertIn('python3 tools/run_cargo_ci.py bash -euo pipefail tools/desktop_wayland_smoke.sh',
                      workflow, 'the Wayland smoke is not run through the reporting wrapper')
        subprocess.run(['bash', '-n', str(script)], check=True, capture_output=True)

    def test_both_prefix_smokes_run_whatever_happened_before_them(self):
        """A skipped smoke is no evidence, and one of the two twins was skippable.

        The CMake prefix install was made unconditional because it had never
        executed in any run; its Make twin stayed behind the native-window step,
        so at 7254497 the scheme-registration fix was confirmed for one prefix
        and unverified for the other.
        """
        workflow = (ROOT / '.github/workflows/debian-build.yml').read_text(encoding='utf-8')
        for twin in ('Make', 'CMake'):
            step = f'- name: Build and smoke test a custom-prefix {twin} install'
            self.assertIn(step, workflow)
            following = workflow[workflow.index(step):].splitlines()[1]
            self.assertIn('if: ${{ always() }}', following,
                          f'the {twin} prefix smoke can still be skipped behind an earlier failure')

    def test_an_invalid_entry_is_refused_by_the_validator_when_one_exists(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_VALIDATE_FAIL': '1'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('desktop-file-validate refused', result.stderr)


if __name__ == '__main__':
    unittest.main()
