import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

review = load('review_cargo_resolutions')
recorder = load('record_cargo_resolution')
LOCK = b'version = 4\n[[package]]\nname = "fixture"\nversion = "1.0.0"\n'


class ReviewTests(unittest.TestCase):
    def artifact(self, root, label, data=LOCK):
        source = root / (label + '-source')
        source.mkdir()
        (source / 'Cargo.lock').write_bytes(data)
        output = root / label
        recorder.record(source, output, commit='expected', run_id=label,
                        tools={'cargo': 'cargo fixture', 'rustc': 'rustc fixture'})
        return (label, output, label)

    def test_equal_graphs_preserve_input_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            inputs = [self.artifact(Path(tmp), label) for label in ('linux', 'windows', 'android')]
            result = review.compare(inputs, 'expected')
            self.assertTrue(result['identical_package_graphs'])
            for _, output, _ in inputs:
                self.assertEqual((output / 'Cargo.lock').read_bytes(), LOCK)

    def test_source_checksum_and_dependency_drift_are_reported(self):
        git = LOCK + b'source = "git+https://example.invalid/fixture#' + b'a' * 40 + b'"\n'
        registry = b'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "'
        left = LOCK + registry + b'a' * 64 + b'"\n'
        right = LOCK + registry + b'b' * 64 + b'"\n'
        dependency = LOCK + b'dependencies = ["other 2.0.0"]\n[[package]]\nname = "other"\nversion = "2.0.0"\n'
        for first, second in [(LOCK, git), (left, right), (LOCK, dependency)]:
            with self.subTest(first=first, second=second), tempfile.TemporaryDirectory() as tmp:
                inputs = [self.artifact(Path(tmp), 'linux', first),
                          self.artifact(Path(tmp), 'windows', second)]
                self.assertFalse(review.compare(inputs, 'expected')['identical_package_graphs'])

    def test_registry_checksums_and_git_pins_fail_closed(self):
        for source, checksum in [
            ('registry+https://github.com/rust-lang/crates.io-index', ''),
            ('registry+https://github.com/rust-lang/crates.io-index', 'invalid'),
            ('git+https://example.invalid/project', ''),
            ('git+https://example.invalid/project#short', ''),
            ('git+https://example.invalid/project#' + 'a' * 40, 'a' * 64),
            ('', 'a' * 64),
            ('unknown+https://example.invalid/project', ''),
        ]:
            data = LOCK + ('source = ' + json.dumps(source) + '\nchecksum = ' + json.dumps(checksum) + '\n').encode()
            with self.subTest(source=source), tempfile.TemporaryDirectory() as tmp:
                _, output, run = self.artifact(Path(tmp), 'linux', data)
                with self.assertRaises(ValueError):
                    review.inspect(output, 'expected', run)

    def test_dangling_duplicate_and_ambiguous_edges_are_refused(self):
        other = b'[[package]]\nname = "other"\nversion = "1.0.0"\n'
        cases = [LOCK + b'dependencies = ["absent"]\n',
                 LOCK + b'dependencies = ["other", "other"]\n' + other,
                 LOCK + b'dependencies = ["other"]\n' + other + other.replace(b'1.0.0', b'2.0.0'),
                 LOCK + b'dependencies = ["invalid dependency with spaces"]\n']
        for data in cases:
            with self.subTest(data=data), tempfile.TemporaryDirectory() as tmp:
                _, output, run = self.artifact(Path(tmp), 'linux', data)
                with self.assertRaises(ValueError):
                    review.inspect(output, 'expected', run)

    def test_qualified_edges_are_unambiguous_and_sources_still_require_review(self):
        source = 'git+https://example.invalid/project#' + 'a' * 40
        data = (LOCK + b'dependencies = ["other 2.0.0"]\n'
                b'[[package]]\nname = "other"\nversion = "1.0.0"\n'
                b'[[package]]\nname = "other"\nversion = "2.0.0"\n' +
                ('source = ' + json.dumps(source) + '\n').encode())
        with tempfile.TemporaryDirectory() as tmp:
            inputs = [self.artifact(Path(tmp), label, data) for label in ('linux', 'windows')]
            result = review.compare(inputs, 'expected')
            self.assertTrue(result['identical_package_graphs'])
            self.assertTrue(result['identical_lock_bytes'])
            self.assertFalse(result['adoption_approved'])
            self.assertIn('git', [item['kind'] for item in result['source_review']['linux']])

    def test_source_credentials_are_refused_before_report_generation(self):
        for source in ['git+https://user:secret@example.invalid/project#' + 'a' * 40,
                       'git+https://example.invalid/project?token=secret#' + 'a' * 40]:
            data = LOCK + ('source = ' + json.dumps(source) + '\n').encode()
            with self.subTest(source=source), tempfile.TemporaryDirectory() as tmp:
                _, output, run = self.artifact(Path(tmp), 'linux', data)
                with self.assertRaises(ValueError) as error:
                    review.inspect(output, 'expected', run)
                self.assertNotIn('secret', str(error.exception))

    def test_relabelled_same_directory_is_not_cross_platform_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            label, directory, run = self.artifact(Path(tmp), 'linux')
            with self.assertRaises(ValueError):
                review.compare([(label, directory, run), ('windows', directory / '.', run)], 'expected')

    def test_lock_byte_and_tool_identity_differences_are_not_graph_differences(self):
        with tempfile.TemporaryDirectory() as tmp:
            inputs = [self.artifact(Path(tmp), 'linux'), self.artifact(Path(tmp), 'windows', LOCK + b'# comment\n')]
            path = inputs[1][1] / 'resolution.json'
            manifest = json.loads(path.read_text())
            manifest['tools']['rustc'] = 'different fixture compiler'
            path.write_text(json.dumps(manifest))
            report = review.compare(inputs, 'expected')
            self.assertTrue(report['identical_package_graphs'])
            self.assertFalse(report['identical_lock_bytes'])
            self.assertFalse(report['identical_tool_versions'])

    def test_size_and_symlink_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, output, run = self.artifact(Path(tmp), 'linux')
            path = output / 'Cargo.lock'
            with patch.object(review, 'MAX_LOCK_BYTES', 1):
                with self.assertRaises(ValueError):
                    review.inspect(output, 'expected', run)
            original = output / 'saved.lock'
            path.rename(original)
            try:
                path.symlink_to(original)
            except (OSError, NotImplementedError):
                return  # Windows runners may not grant symlink creation.
            with self.assertRaises(ValueError):
                review.inspect(output, 'expected', run)

    def test_wrong_identity_and_tampering_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, output, run = self.artifact(Path(tmp), 'linux')
            for commit, run_id in [('wrong', run), ('expected', 'wrong')]:
                with self.assertRaises(ValueError):
                    review.inspect(output, commit, run_id)
            (output / 'Cargo.lock').write_bytes(LOCK + b'# changed\n')
            with self.assertRaises(ValueError):
                review.inspect(output, 'expected', run)

    def test_invalid_locks_and_missing_tools_refused(self):
        for data in [b'version = 4\n', b'not TOML', LOCK + LOCK.split(b'version = 4\n')[1]]:
            with self.subTest(data=data), tempfile.TemporaryDirectory() as tmp:
                _, output, run = self.artifact(Path(tmp), 'linux', data)
                with self.assertRaises(ValueError):
                    review.inspect(output, 'expected', run)
        with tempfile.TemporaryDirectory() as tmp:
            _, output, run = self.artifact(Path(tmp), 'linux')
            path = output / 'resolution.json'
            manifest = json.loads(path.read_text())
            manifest['tools'] = {}
            path.write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                review.inspect(output, 'expected', run)

    def test_missing_and_duplicate_platforms_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            item = self.artifact(Path(tmp), 'linux')
            for inputs in [[item], [item, item]]:
                with self.assertRaises(ValueError):
                    review.compare(inputs, 'expected')
