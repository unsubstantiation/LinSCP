import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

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
        for field in [b'source = "git+https://example.invalid/fixture"\n',
                      b'checksum = "fixture"\n', b'dependencies = ["other 2.0.0"]\n']:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                inputs = [self.artifact(Path(tmp), 'linux'),
                          self.artifact(Path(tmp), 'windows', LOCK + field)]
                self.assertFalse(review.compare(inputs, 'expected')['identical_package_graphs'])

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
