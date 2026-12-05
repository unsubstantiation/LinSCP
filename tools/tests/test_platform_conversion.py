"""Regressions of the platform-conversion check.

The check guards the Linux-only conversion and product naming, so it has
to fail on the constructs it claims to catch and stay quiet about the
allowlisted external identifiers.
"""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import check_platform_conversion as check


class ConversionCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / 'source/linux').mkdir(parents=True)
        (self.root / 'source/gui').mkdir(parents=True)
        (self.root / 'automation').mkdir(parents=True)
        (self.root / 'debian').mkdir(parents=True)
        (self.root / 'docs').mkdir(parents=True)
        (self.root / 'tools').mkdir(parents=True)
        (self.root / '.github').mkdir(parents=True)
        self.addCleanup(self.tmp.cleanup)

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def names(self, findings):
        return sorted(name for _, _, name, _, _ in findings)

    def test_the_real_tree_has_no_windows_construct(self):
        self.assertEqual(check.collect(), [])

    def test_unreadable_utf8_source_is_reported_not_silently_skipped(self):
        path = self.root / 'source/linux/Bad.cpp'
        path.write_bytes(b'\xff\xfe\x00')
        findings = check.collect(self.root)
        self.assertTrue(any(p == path and name == 'unreadable-source'
                            for p, _, name, _, _ in findings), findings)

    def test_platform_host_exclusions_are_explicit(self):
        for name in ('crates/sshboss-platform/src/windows.rs',
                     'crates/sshboss-platform/src/android.rs',
                     'crates/sshboss-tauri/src/windows.rs'):
            path = self.write(name, 'int f() { return CreateFile(); }')
            self.assertEqual(check.find_windows_constructs(path, path.read_text(encoding='utf-8'), self.root), [])

    def test_the_retired_product_name_is_found(self):
        retired = 'lin' + 'scp'
        self.write('docs/brand.md', 'This program was renamed from ' + retired + '.\n')
        findings = check.check_former_name_absent(self.root)
        self.assertIn('former-name', self.names(findings))

    def test_the_checker_does_not_spell_the_name_it_retired(self):
        """A literal copy here would be the one occurrence it cannot report."""
        source = pathlib.Path(check.__file__).read_text(encoding='utf-8')
        self.assertNotIn('lin' + 'scp', source.lower())

    def test_the_retired_short_form_is_found_but_lscpu_is_not(self):
        self.write('docs/short.md', 'the ' + 'ls' + 'cp' + '1$ token\n')
        self.write('docs/probe.md', 'run lscpu and read the topology\n')
        findings = check.check_former_name_absent(self.root)
        self.assertEqual([f[0].name for f in findings], ['short.md'])

    def test_a_base64_header_of_the_retired_name_is_found(self):
        import base64
        encoded = base64.b64encode(('LS' + 'CP' + 'BAK1\x01').encode()).decode()
        self.write('docs/stub.md', "'data_base64': '" + encoded + "'\n")
        findings = check.check_former_name_absent(self.root)
        self.assertIn('former-name', self.names(findings))

    def test_the_real_tree_has_no_retired_product_name(self):
        self.assertEqual(check.check_former_name_absent(), [])

    def test_a_stale_upstream_product_reference_is_found(self):
        stale = 'Win' + 'SCP-style interface'
        self.write('docs/brand.md', stale + '\n')
        findings = check.check_brand_references(self.root)
        self.assertIn('brand-reference', self.names(findings))

    def test_the_acknowledgement_is_the_one_allowed_reference(self):
        """NOTICE states the history and records the pinned upstream tree.

        Those two spans are the whole allowlist: a reader can check the fork's
        origin, and nothing else in the repository carries the name.
        """
        product = 'Win' + 'SCP'
        notice = ('SSHBoss began as a fork of ' + product + '.\n'
                  'Provenance: https://github.com/'
                  + product.lower() + '/' + product.lower()
                  + '/tree/246bbd42342c4443bd9ff806e91dc0bca9f83869\n')
        self.write('NOTICE', notice)
        self.assertEqual(check.check_brand_references(self.root), [])

    def test_an_inherited_identifier_outside_the_acknowledgement_is_a_finding(self):
        """The XML namespace used to be allowlisted as a compatibility identifier.

        It is SSHBoss's own namespace now, so a file that still carries the old one
        is describing a format this program does not write - a reference like any
        other, and one a consumer would act on.
        """
        xmlns = 'http://' + 'win' + 'scp' + '.net/schema/session/1.0'
        self.write('docs/brand.md', 'The log namespace is ' + xmlns + '.\n')
        findings = check.check_brand_references(self.root)
        self.assertIn('brand-reference', self.names(findings))
        self.assertTrue(any('win' + 'scp' in str(finding[-1]).lower() for finding in findings), findings)

    def test_a_windows_api_call_is_found(self):
        path = self.write('source/linux/Platform.cpp',
                          'int f() { return (int)GetTempPath(MAX_PATH, buf); }\n')
        findings = check.find_windows_constructs(
            path, check.strip_comments(path, path.read_text(encoding='utf-8')), self.root)
        self.assertIn('win32-api', self.names(findings))

    def test_a_windows_header_is_found(self):
        path = self.write('source/linux/Platform.cpp',
                          '#include <windows.h>\n')
        findings = check.find_windows_constructs(
            path, check.strip_comments(path, path.read_text(encoding='utf-8')), self.root)
        self.assertIn('win32-headers', self.names(findings))

    def test_a_windows_only_branch_is_found(self):
        path = self.write('source/linux/Platform.cpp',
                          '#ifdef _WIN32\nint f() { return 1; }\n#endif\n')
        findings = check.find_windows_constructs(
            path, check.strip_comments(path, path.read_text(encoding='utf-8')), self.root)
        self.assertIn('win32-macros', self.names(findings))

    def test_a_windows_environment_variable_is_found(self):
        path = self.write('source/gui/sshboss_gui.py',
                          'root = os.environ["APPDATA"]\n')
        findings = check.find_windows_constructs(
            path, check.strip_comments(path, path.read_text(encoding='utf-8')), self.root)
        self.assertIn('win32-env', self.names(findings))

    def test_a_windows_drive_letter_is_found(self):
        path = self.write('source/linux/PathUtil.cpp',
                          'const char * p = "C:\\\\Users";\n')
        findings = check.find_windows_constructs(
            path, check.strip_comments(path, path.read_text(encoding='utf-8')), self.root)
        self.assertIn('win32-drive-letter', self.names(findings))

    def test_a_comment_naming_a_windows_path_is_not_a_finding(self):
        path = self.write('source/linux/PathUtil.cpp',
                          '// a path like "C:\\\\Users" keeps its backslashes\n'
                          '/* and so does "D:\\\\Data" */\n')
        findings = check.find_windows_constructs(
            path, check.strip_comments(path, path.read_text(encoding='utf-8')), self.root)
        self.assertEqual(findings, [])

    def test_a_test_fixture_may_hold_a_windows_path(self):
        path = self.write('source/linux/tests/UnitTest.cpp',
                          'const char * p = "C:\\\\Users";\n')
        findings = check.find_windows_constructs(
            path, check.strip_comments(path, path.read_text(encoding='utf-8')), self.root)
        self.assertEqual(findings, [])

    def test_a_windows_file_in_the_tree_is_found(self):
        self.write('debian/install.bat', '@echo off\n')
        findings = check.check_windows_files(self.root)
        self.assertIn('windows-file', self.names(findings))

    def test_a_removed_artefact_is_found(self):
        self.write('source/linux/libsshboss.h', '/* the Windows C ABI */\n')
        findings = check.check_removed_artefacts(self.root)
        self.assertIn('windows-artefact', self.names(findings))

    def test_an_installer_that_misses_a_file_is_found(self):
        for relative in check.INSTALLERS.values():
            self.write(relative, '\n')
        findings = check.check_installed_files(self.root)
        self.assertIn('install-layout', self.names(findings))
        self.assertEqual(len(findings), len(check.INSTALLED_FILES) * 3)

    def test_an_operation_phrase_ending_in_a_preposition_is_found(self):
        self.write('source/linux/Script.cpp',
                   'Texts::LocalError("expansion of", path, error);\n')
        findings = check.check_error_templates(self.root)
        self.assertIn('error-template', self.names(findings))

    def test_an_operation_phrase_that_fits_is_not_a_finding(self):
        self.write('source/linux/Script.cpp',
                   'Texts::LocalError("expand the file name", path, error);\n')
        self.assertEqual(check.check_error_templates(self.root), [])


if __name__ == '__main__':
    unittest.main()
