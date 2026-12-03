#!/usr/bin/env python3
"""Report source citation coverage, never runtime or behavioral coverage.

Counts lexical Rust test attributes (including cfg-gated cases), using the
same pattern as check_ci_test_execution. Comments/macros can affect counts.
Run from any directory; --root supports isolated fixture repositories.
"""
import argparse
import json
import pathlib
import re

from check_ci_test_execution import RUST_TEST
from check_upstream_parity import CASE_SOURCES, ROOT


# Same lexical shape used for Rust case citations by the parity validator.
# This is not a Rust parser: duplicate names in different modules stay ambiguous.
NAMED_TEST = re.compile(
    r"#\[(?:tokio::)?test[^\]]*\]"
    r"(?:\s*(?://[^\n]*|#\[[^\]]*\]))*"
    r"\s*(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def collect(root, sources):
    inventory = json.loads((root / 'docs/upstream-parity.json').read_text(encoding='utf-8'))
    citations = {}
    for row in inventory.get('capabilities', []):
        for suite, cases in row.get('checks', {}).items():
            if suite in sources:
                citations.setdefault(sources[suite], set()).update(cases)
    files = []
    for path in sorted((root / 'crates').rglob('*.rs')):
        text = path.read_text(encoding='utf-8')
        count = len(RUST_TEST.findall(text))
        if count:
            relative = path.relative_to(root).as_posix()
            names = set(NAMED_TEST.findall(text))
            cited = citations.get(relative, set())
            files.append({'path': relative, 'attributes': count,
                          'named_tests': sorted(names),
                          'cited_names': sorted(names & cited),
                          'uncited_names': sorted(names - cited),
                          'suites': sorted(s for s, p in sources.items() if p == relative)})
    blocked = []
    for platform, record in sorted(inventory['verification']['platforms'].items()):
        for suite, reason in sorted(record.get('not_runnable', {}).items()):
            blocked.append({'platform': platform, 'suite': suite, 'reason': reason})
    return {'files': files, 'not_runnable': blocked,
            'total_attributes': sum(f['attributes'] for f in files),
            'unmapped_attributes': sum(f['attributes'] for f in files if not f['suites'])}


def cell(value):
    return str(value).replace('|', '\\|').replace('\n', ' ')


def render(report):
    lines = ['# Rust test citation inventory', '',
             'Source inventory only: no tests were executed by this report.',
             'Mapped means a file is addressable by the parity validator, not that',
             'every case is cited, runnable on every platform, or behaviorally verified.',
             'Counts are lexical test attributes, including platform-gated cases.', '',
             f"Total attributes: {report['total_attributes']}; in unmapped files: {report['unmapped_attributes']}.", '',
             '| Source | Attributes | Citation suites |', '| --- | ---: | --- |']
    for file in report['files']:
        lines.append(f"| {cell(file['path'])} | {file['attributes']} | {cell(', '.join(file['suites']) or 'UNMAPPED')} |")
    lines += ['', '## Named Rust case citations', '',
              'Lexical names, not execution coverage. Duplicate names within a file',
              'are collapsed; suite aliases share that file. Only capability checks',
              'supply names. cfg/ignore gates and actual test results are not inferred.', '',
              '| Source | Cited names | Names without a capability citation |',
              '| --- | ---: | --- |']
    for file in report['files']:
        lines.append(f"| {cell(file['path'])} | {len(file['cited_names'])} | {cell(', '.join(file['uncited_names']) or '—')} |")
    lines += ['', '## Suites explicitly marked not runnable', '',
              'These are ledger declarations, not fresh execution results.', '',
              '| Platform | Suite | Reason |', '| --- | --- | --- |']
    for entry in report['not_runnable']:
        lines.append('| ' + ' | '.join(cell(entry[k]) for k in ('platform', 'suite', 'reason')) + ' |')
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=pathlib.Path, default=ROOT)
    parser.add_argument('--json', action='store_true', help='emit structured source inventory')
    args = parser.parse_args()
    report = collect(args.root, CASE_SOURCES)
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else render(report), end='\n' if args.json else '')


if __name__ == '__main__':
    main()
