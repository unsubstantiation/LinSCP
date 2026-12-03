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

    def test_named_citations_union_aliases_without_counting_helpers_or_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'crates/example/src/lib.rs'
            source.parent.mkdir(parents=True)
            (root / 'docs').mkdir()
            source.write_text("""#[test]
fn cited() {}
#[tokio::test]
#[ignore]
async fn ignored_case() {}
fn helper() {}
#[cfg(windows)]
#[test]
fn uncited() {}
mod duplicate { #[test] fn cited() {} }
""", encoding='utf-8')
            inventory = {'capabilities': [
                {'checks': {'first': ['cited', 'helper'], 'alias': ['cited', 'ignored_case']}},
                {'checks': {'first': ['cited'], 'unknown': ['uncited']}}],
                'verification': {'platforms': {'linux': {'not_runnable': {'alias': 'fixture only'}}}}}
            (root / 'docs/upstream-parity.json').write_text(json.dumps(inventory), encoding='utf-8')
            sources = {'first': 'crates/example/src/lib.rs', 'alias': 'crates/example/src/lib.rs'}
            report = collect(root, sources)
            file = report['files'][0]
            self.assertEqual(file['attributes'], 4)
            self.assertEqual(file['named_tests'], ['cited', 'ignored_case', 'uncited'])
            self.assertEqual(file['cited_names'], ['cited', 'ignored_case'])
            self.assertEqual(file['uncited_names'], ['uncited'])
            self.assertEqual(report['not_runnable'][0]['suite'], 'alias')
            self.assertIn('not execution coverage', render(report))
            self.assertEqual(report, collect(root, sources))

    def test_empty_inventory(self):
        report = {'files': [], 'not_runnable': [], 'total_attributes': 0, 'unmapped_attributes': 0}
        self.assertIn('Total attributes: 0', render(report))
