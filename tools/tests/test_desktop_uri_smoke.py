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
printf '[MIME Cache]\\n%s=linscp.desktop;\\n' "$scheme" > "$dir/mimeinfo.cache"
''',
    'xdg-mime': '''#!/bin/sh
list="$XDG_CONFIG_HOME/mimeapps.list"
case $1 in
  default)
    [ "${STUB_MIME_REFUSE:-}" = 1 ] && { echo "stub: refused" >&2; exit 1; }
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
case $1 in
  version) echo "stub gio 2.0" ;;
  launch)
    line=$(resolve "$(basename "$2")") || { echo "stub: no such entry" >&2; exit 1; }
    ;;
  open)
    scheme=x-scheme-handler/${2%%://*}
    default=$(xdg-mime query default "$scheme") || { echo "stub: no default" >&2; exit 1; }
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
    echo "LinSCP"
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
        shutil.copy(source, prefix / 'bin' / 'linscp-gui')
        os.chmod(prefix / 'bin' / 'linscp-gui', 0o755)
        if entry is None:
            subprocess.run(
                ['python3', str(ROOT / 'tools' / 'install_desktop_entry.py'),
                 '--prefix', str(prefix), '--template', str(ROOT / 'debian' / 'linscp.desktop')],
                check=True, capture_output=True, text=True)
        else:
            (prefix / 'share' / 'applications' / 'linscp.desktop').write_text(entry, encoding='utf-8')
        return prefix

    def run_smoke(self, prefix, label='stub', env=None, budget=4):
        environment = dict(os.environ)
        environment['PATH'] = f'{self.stub_dir}:{environment["PATH"]}'
        environment['STUB_STATE_DIR'] = str(self.state)
        environment['LINSCP_URI_SMOKE_BUDGET'] = str(budget)
        environment['LINSCP_URI_SMOKE_WM_BUDGET'] = '2'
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
        self.assertEqual(result.stdout.count(str(prefix / 'bin' / 'linscp-gui')), 2,
                         result.stdout)
        # The database the script insisted on is the one the stubs wrote.
        cache = prefix / 'share' / 'applications' / 'mimeinfo.cache'
        self.assertTrue(cache.is_file())
        self.assertIn('x-scheme-handler/sftp=linscp.desktop;',
                      cache.read_text(encoding='utf-8'))

    def test_an_entry_that_relies_on_path_is_refused_before_any_launch(self):
        template = (ROOT / 'debian' / 'linscp.desktop').read_text(encoding='utf-8')
        prefix = self.prefix(entry=template)  # Exec=linscp-gui %u, TryExec=linscp-gui
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Exec does not name the prefix executable', result.stderr)
        self.assertFalse((self.state / 'pid').exists(), 'nothing may be launched')

    def test_an_entry_that_cannot_take_a_url_is_refused(self):
        prefix = self.prefix()
        entry = prefix / 'share' / 'applications' / 'linscp.desktop'
        entry.write_text(entry.read_text(encoding='utf-8').replace(' %u\n', '\n'),
                         encoding='utf-8')
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Exec takes no URL argument', result.stderr)

    def test_an_entry_that_does_not_advertise_the_scheme_is_refused(self):
        prefix = self.prefix()
        entry = prefix / 'share' / 'applications' / 'linscp.desktop'
        entry.write_text(entry.read_text(encoding='utf-8').replace(
            'x-scheme-handler/sftp;', ''), encoding='utf-8')
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not advertise x-scheme-handler/sftp', result.stderr)

    def test_a_staging_path_leaked_into_exec_is_refused(self):
        prefix = self.prefix()
        entry = prefix / 'share' / 'applications' / 'linscp.desktop'
        text = entry.read_text(encoding='utf-8')
        leaked = text.replace(str(prefix), f'{self.root}/debian/linscp/usr')
        entry.write_text(leaked, encoding='utf-8')
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue('Exec leaked a packaging or staging path' in result.stderr
                        or 'Exec does not name the prefix executable' in result.stderr,
                        result.stderr)

    def test_a_database_that_selects_something_else_is_not_the_claim(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_MIME_SELECTED': 'other.desktop'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the desktop selected 'other.desktop'", result.stderr)
        self.assertFalse((self.state / 'pid').exists(),
                         'a wrong selection must stop before any delivery')

    def test_an_empty_selection_says_which_half_of_the_chain_disagreed(self):
        """The failure three consecutive commits produced, verbatim and empty.

        The step is a plain `run:` with no wrapper, so only a workflow command
        reaches an annotation, and the job log sits on a blob host that a reader
        of the annotations cannot open. The causes therefore have to be notices
        on stdout: on stderr they are invisible to everyone but a person who can
        open the log, which is what made three identical reports undiagnosable.
        """
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_MIME_EMPTY': '1'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the desktop selected '' for x-scheme-handler/sftp", result.stderr)

        notices = [line for line in result.stdout.splitlines()
                   if line.startswith('::notice::')]
        self.assertTrue(notices, 'the causes must reach an annotation, not only the log')
        joined = '\n'.join(notices)
        # Registration worked and the query came back empty. Those are different
        # failures with different causes, and the report keeps them apart: the
        # list says what was written, the query says what the desktop answered.
        self.assertIn('mimeapps.list: x-scheme-handler/sftp=linscp.desktop', joined)
        self.assertIn("xdg-mime query default x-scheme-handler/sftp -> ''", joined)
        self.assertIn('mimeinfo.cache', joined)
        self.assertIn('XDG_DATA_DIRS=', joined)
        # The backend's own view is asked for too, because `xdg-mime query` and
        # `gio mime` can disagree and only one of them is the delivery path.
        self.assertIn('gio mime x-scheme-handler/sftp ->', joined)

    def test_a_wrong_selection_reports_its_causes_as_notices_too(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_MIME_SELECTED': 'other.desktop'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the desktop selected 'other.desktop'", result.stderr)
        self.assertIn("xdg-mime query default x-scheme-handler/sftp -> 'other.desktop'",
                      result.stdout)

    def test_a_refused_default_registration_is_reported(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_MIME_REFUSE': '1'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('refused to make linscp.desktop the default', result.stderr)

    def test_a_cache_that_omits_the_scheme_is_reported(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_CACHE_SCHEME': 'x-scheme-handler/other'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not list linscp.desktop for x-scheme-handler/sftp', result.stderr)

    def test_a_window_owned_by_another_executable_is_not_the_prefix_install(self):
        # The runner has a system install too; a name search would be satisfied
        # by it, and the claim would be unearned. Attribution has to refuse it.
        prefix = self.prefix()
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        shutil.copy('/bin/sleep', elsewhere / 'linscp-gui')
        os.chmod(elsewhere / 'linscp-gui', 0o755)
        result = self.run_smoke(prefix, env={'STUB_LAUNCH_EXE': str(elsewhere / 'linscp-gui')})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('the window belongs to', result.stderr)
        self.assertIn('not the prefix executable', result.stderr)

    def test_a_window_that_never_appears_names_what_was_on_the_display(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_NO_WINDOW': '1'}, budget=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no LinSCP window within 2 seconds', result.stderr)
        self.assertIn('no process from', result.stderr)

    def test_a_missing_desktop_tool_is_a_refusal_not_a_silent_pass(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_CACHE_SCHEME': 'x-scheme-handler/sftp'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # Removing the tool the discovery claim rests on has to stop the script.
        (self.stub_dir / 'update-desktop-database').unlink()
        result = self.run_smoke(prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('update-desktop-database is not installed', result.stderr)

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
        self.assertIn('xdotool search --onlyvisible --pid "$app"', workflow)
        self.assertIn('xprop -root _NET_SUPPORTED', workflow)
        self.assertIn('getwindowname %@', workflow)
        # Both prefix installs deliver through the shared smoke rather than
        # naming the entry inline, so one implementation carries the claim.
        self.assertEqual(workflow.count('tools/desktop_uri_smoke.sh "$PREFIX_DIR"'), 2)
        self.assertNotIn('gio launch "$PREFIX_DIR/share/applications/linscp.desktop"', workflow)

    def test_an_invalid_entry_is_refused_by_the_validator_when_one_exists(self):
        prefix = self.prefix()
        result = self.run_smoke(prefix, env={'STUB_VALIDATE_FAIL': '1'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('desktop-file-validate refused', result.stderr)


if __name__ == '__main__':
    unittest.main()
