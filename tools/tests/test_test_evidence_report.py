"""The citation report must not turn file mappings into execution claims."""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from report_test_evidence import collect, render


class EvidenceReportTests(unittest.TestCase):
    def test_counts_mapped_and_unmapped_attributes_and_retains_blocked_suites(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / 'crates/example/src').mkdir(parents=True)
            (root / 'docs').mkdir()
            (root / 'crates/example/src/lib.rs').write_text('#[test]\nfn one() {}\n', encoding='utf-8')
            (root / 'crates/example/src/other.rs').write_text('#[cfg(windows)]\n#[tokio::test]\nasync fn two() {}\n', encoding='utf-8')
            (root / 'docs/upstream-parity.json').write_text(json.dumps({'verification': {'platforms': {
                'linux': {'not_runnable': {'old': 'historical | pointer\nonly'}}}}}), encoding='utf-8')
            report = collect(root, {'alias-b': 'crates/example/src/lib.rs', 'alias-a': 'crates/example/src/lib.rs'})
            self.assertEqual(report['total_attributes'], 2)
            self.assertEqual(report['unmapped_attributes'], 1)
            self.assertEqual(report['files'][0]['suites'], ['alias-a', 'alias-b'])
            self.assertEqual(report['not_runnable'][0]['suite'], 'old')
            text = render(report)
            self.assertIn('no tests were executed', text)
            self.assertIn('UNMAPPED', text)
            self.assertIn('historical \\| pointer only', text)
            self.assertEqual(collect(root, {} )['unmapped_attributes'], 2)

    def test_empty_inventory(self):
        report = {'files': [], 'not_runnable': [], 'total_attributes': 0, 'unmapped_attributes': 0}
        self.assertIn('Total attributes: 0', render(report))
