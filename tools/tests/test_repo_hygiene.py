"""Regressions for tools/check_repo_hygiene.py."""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import check_repo_hygiene as hygiene


class RepoHygieneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def names(self, findings):
        return [name for _, _, name, _, _ in findings]

    def test_real_repository_passes_hygiene(self):
        self.assertEqual(hygiene.collect(), [])

    def test_only_the_acknowledgement_names_the_upstream_project(self):
        """The name lives in NOTICE and nowhere else, checked against the tree.

        `test_real_repository_passes_hygiene` asks the checker whether any
        allowlisted span is out of place; this asks the weaker, more direct
        question a reader cares about - which files mention it at all - so that a
        new allowlist entry, or a file the checker skips, cannot quietly widen it.
        """
        import check_platform_conversion as conversion
        name = 'win' + 'scp'
        offenders = []
        for path in sorted(pathlib.Path(hygiene.ROOT).rglob('*')):
            if not path.is_file():
                continue
            relative = path.relative_to(hygiene.ROOT)
            if any(part in conversion.SKIP_DIRECTORIES for part in relative.parts):
                continue
            try:
                text = path.read_text(encoding='utf-8')
            except (OSError, UnicodeDecodeError):
                continue
            if name in text.lower():
                offenders.append(str(relative))
        self.assertEqual(offenders, ['NOTICE'])

    def test_the_retired_product_name_is_gone_from_the_tree(self):
        """The rename is complete only if nothing still carries the old name.

        The acknowledgement only excuses the upstream project; the name this
        program itself used to have has no allowlist and no exception.
        """
        import check_platform_conversion as conversion
        self.assertEqual(conversion.check_former_name_absent(hygiene.ROOT), [])

    def test_os_cfg_in_portable_crate_is_rejected(self):
        self.write(
            'crates/sshboss-proto/src/lib.rs',
            '#[cfg(target_os = "windows")]\npub fn bad() {}\n',
        )
        findings = hygiene.check_crate_boundaries(self.root)
        self.assertIn('crate-os-cfg', self.names(findings))

    def test_os_dependency_in_portable_crate_manifest_is_rejected(self):
        self.write(
            'crates/sshboss-engine/Cargo.toml',
            '[package]\nname = "sshboss-engine"\n[dependencies]\nwindows-sys = "0.59"\n',
        )
        findings = hygiene.check_crate_boundaries(self.root)
        self.assertIn('crate-os-dependency', self.names(findings))

    def test_os_cfg_and_deps_in_platform_and_tauri_crates_are_allowed(self):
        self.write(
            'crates/sshboss-platform/Cargo.toml',
            '[package]\nname = "sshboss-platform"\n'
            '[target.\'cfg(windows)\'.dependencies]\nwindows-sys = "0.59"\n',
        )
        self.write(
            'crates/sshboss-platform/src/lib.rs',
            '#[cfg(windows)]\npub mod windows;\n'
            '#[cfg(target_os = "android")]\npub mod android;\n',
        )
        self.write(
            'crates/sshboss-tauri/src/lib.rs',
            '#[cfg_attr(mobile, tauri::mobile_entry_point)]\npub fn run() {}\n',
        )
        self.assertEqual(hygiene.check_crate_boundaries(self.root), [])

    def test_os_fixture_inside_crate_unit_tests_is_allowed(self):
        # A unit test may build an OS-specific fixture (a FIFO, a symlink) to
        # prove a fail-closed path; that is not production OS code.
        self.write(
            'crates/sshboss-proto/src/s3.rs',
            'pub fn guarded() {}\n'
            '#[cfg(test)]\nmod tests {\n'
            '    #[cfg(unix)]\n    #[test]\n    fn rejects_fifo() {}\n'
            '}\n',
        )
        self.assertEqual(hygiene.check_crate_boundaries(self.root), [])

    def test_os_cfg_after_the_unit_test_module_is_still_rejected(self):
        self.write(
            'crates/sshboss-proto/src/s3.rs',
            '#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n'
            '#[cfg(target_os = "windows")]\npub fn shipped() {}\n',
        )
        self.assertIn('crate-os-cfg', self.names(hygiene.check_crate_boundaries(self.root)))

    def test_rust_literals_and_nested_comments_do_not_break_test_ranges(self):
        self.write(
            'crates/sshboss-proto/src/test.rs',
            '#[cfg(test)]\nmod tests {\n'
            '    const URL: &str = "https://example.test/{item}";\n'
            '    const RAW: &str = r##"raw \" } // still a string"##;\n'
            "    const BRACE: char = '}';\n"
            '    /* { /* nested } */ { */\n'
            '    #[cfg(unix)] fn fixture() {}\n'
            '}\n'
            '#[cfg(windows)] fn production() {}\n',
        )
        findings = hygiene.check_crate_boundaries(self.root)
        self.assertEqual(self.names(findings), ['crate-os-cfg'])
        self.assertIn('windows', findings[0][4])

    def test_test_function_does_not_exempt_following_production_module(self):
        self.write(
            'crates/sshboss-proto/src/test.rs',
            '#[cfg(test)] fn helper() {}\n'
            'mod production { #[cfg(unix)] fn shipped() {} }\n',
        )
        self.assertIn('crate-os-cfg', self.names(hygiene.check_crate_boundaries(self.root)))

    def test_raw_fetch_or_tauri_outside_ui_transport_is_rejected(self):
        self.write(
            'ui/src/components/pane.ts',
            'export async function load() { return fetch("/api/status"); }\n',
        )
        self.write(
            'ui/src/state/store.ts',
            'export const isNative = Boolean((window as any).__TAURI_INTERNALS__);\n',
        )
        findings = hygiene.check_ui_transport_boundary(self.root)
        self.assertEqual(self.names(findings), ['ui-raw-transport', 'ui-raw-transport'])

    def test_fetch_and_tauri_inside_ui_transport_are_allowed(self):
        self.write(
            'ui/src/transport/client.ts',
            'export function hasTauri() { return Boolean((window as any).__TAURI_INTERNALS__); }\n'
            'export function httpCall(u: string) { return fetch(u); }\n',
        )
        self.assertEqual(hygiene.check_ui_transport_boundary(self.root), [])

    def test_unlisted_brand_in_rust_or_ui_is_rejected(self):
        bad = 'Win' + 'SCP'
        self.write('crates/sshboss-types/src/lib.rs', f'// {bad} helper\n')
        findings = hygiene.collect(self.root)
        self.assertIn('brand-reference', self.names(findings))

    def test_a_refusal_worded_two_ways_is_rejected(self):
        """The shape D7 found: one answer, a period's difference between sites."""
        self.write(
            'crates/sshboss-service/src/lib.rs',
            'pub fn open() -> Result<(), String> {\n'
            '    Err("Wildcard SSH host keys are not supported".to_string())\n'
            '}\n'
            'pub fn validate() -> Result<(), String> {\n'
            '    Err("Wildcard SSH host keys are not supported.".to_string())\n'
            '}\n',
        )
        findings = hygiene.check_refusal_wording(self.root)
        self.assertEqual(self.names(findings), ['refusal-two-spellings'] * 2)

    def test_a_refusal_written_beside_its_constant_is_rejected(self):
        """Settling a refusal means the constant is the only place it is written."""
        self.write(
            'crates/sshboss-service/src/lib.rs',
            'pub(crate) const WILDCARD_SSH_HOST_KEYS_UNSUPPORTED: &str =\n'
            '    "Wildcard SSH host keys are not supported.";\n'
            'pub fn open() -> Result<(), String> {\n'
            '    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n'
            '}\n'
            'pub fn validate() -> Result<(), String> {\n'
            '    Err("Wildcard SSH host keys are not supported.".to_string())\n'
            '}\n',
        )
        findings = hygiene.check_refusal_wording(self.root)
        self.assertEqual(self.names(findings), ['refusal-written-beside-its-constant'])
        self.assertEqual(findings[0][1], 7, 'the finding names the site, not the constant')

    def test_a_refusal_only_its_constant_words_passes(self):
        """Uses by name, a quotation in a comment and an assertion are not sites."""
        self.write(
            'crates/sshboss-service/src/lib.rs',
            '/// Refuses a wildcard host key with\n'
            '/// "Wildcard SSH host keys are not supported." so the answer is one sentence.\n'
            'pub(crate) const WILDCARD_SSH_HOST_KEYS_UNSUPPORTED: &str =\n'
            '    "Wildcard SSH host keys are not supported.";\n'
            'pub fn open() -> Result<(), String> {\n'
            '    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n'
            '}\n'
            'pub fn validate() -> Result<(), String> {\n'
            '    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n'
            '}\n'
            '#[cfg(test)]\n'
            'mod tests {\n'
            '    #[test]\n'
            '    fn one_spelling() {\n'
            '        assert!("Wildcard SSH host keys are not supported.".len() > 0);\n'
            '    }\n'
            '}\n',
        )
        self.assertEqual(hygiene.check_refusal_wording(self.root), [])

    def test_a_server_reply_and_an_assertion_are_not_refusal_sites(self):
        """`monitor.rs` parses a server's words; that is a comparison, not an answer."""
        self.write(
            'crates/sshboss-service/src/monitor.rs',
            'pub fn parses(reply: &str) -> bool {\n'
            '    reply.to_ascii_lowercase().starts_with("not supported")\n'
            '}\n'
            'pub fn reports(reply: &str) -> bool {\n'
            '    reply.contains("the server cannot accept that command")\n'
            '}\n',
        )
        self.assertEqual(hygiene.check_refusal_wording(self.root), [])

    def test_two_refusals_that_differ_by_more_than_punctuation_are_left_alone(self):
        """The granted-folder resume refusal is two answers, not one spelled twice.

        The short form belongs to an endpoint that takes `resume` and has no append
        to refuse; the long form belongs to the two sites that take both. A rule
        that collapsed them would make one of the two say something false.
        """
        self.write(
            'crates/sshboss-service/src/lib.rs',
            'pub(crate) const VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS: &str =\n'
            '    "Verified resume is not supported for granted folders.";\n'
            'pub(crate) const VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS: &str =\n'
            '    "Verified resume is not supported for granted folders; append is also unsupported.";\n'
            'pub fn download() -> Result<(), String> {\n'
            '    Err(VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS.to_string())\n'
            '}\n'
            'pub fn queue() -> Result<(), String> {\n'
            '    Err(VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS.to_string())\n'
            '}\n',
        )
        self.assertEqual(hygiene.check_refusal_wording(self.root), [])

    def test_the_refusal_wording_rule_covers_the_whole_service_crate(self):
        """A duplicate in any module of the crate is a finding, not only lib.rs."""
        self.write(
            'crates/sshboss-service/src/queue.rs',
            'pub fn worker() -> Result<(), String> {\n'
            '    Err("Refusing to transfer a remote symlink.".to_string())\n'
            '}\n',
        )
        self.write(
            'crates/sshboss-service/src/tabs.rs',
            'pub fn tab() -> Result<(), String> {\n'
            '    Err("Refusing to transfer a remote symlink".to_string())\n'
            '}\n',
        )
        findings = hygiene.check_refusal_wording(self.root)
        self.assertEqual(self.names(findings), ['refusal-two-spellings'] * 2)
        self.assertEqual({str(path.name) for path, *_ in findings}, {'queue.rs', 'tabs.rs'})

if __name__ == '__main__':
    unittest.main()
