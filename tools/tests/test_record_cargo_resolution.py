"""Preserving resolution must neither resolve dependencies nor modify input."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('resolution', Path(__file__).resolve().parents[1] / 'record_cargo_resolution.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ResolutionTests(unittest.TestCase):
    def test_preserves_exact_bytes_and_records_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b'# fixture, not a resolved workspace lock\r\nversion = 4\r\n'
            (root / 'Cargo.lock').write_bytes(data)
            output = root / 'output'
            manifest = module.record(root, output, commit='fixture-commit', run_id='42', tools={'cargo': 'fixture'})
            self.assertEqual((output / 'Cargo.lock').read_bytes(), data)
            self.assertEqual((root / 'Cargo.lock').read_bytes(), data)
            self.assertEqual(manifest['cargo_lock_sha256'], hashlib.sha256(data).hexdigest())
            self.assertEqual(json.loads((output / 'resolution.json').read_text()), manifest)
            self.assertEqual(manifest['commit'], 'fixture-commit')

    def test_missing_or_empty_lock_fails_without_producing_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for data in [None, b'']:
                if data is not None:
                    (root / 'Cargo.lock').write_bytes(data)
                with self.assertRaises((FileNotFoundError, ValueError)):
                    module.record(root, root / 'output', commit='fixture', run_id='1', tools={})
                self.assertFalse((root / 'output/resolution.json').exists())


if __name__ == '__main__':
    unittest.main()
