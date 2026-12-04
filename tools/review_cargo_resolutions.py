#!/usr/bin/env python3
"""Compare downloaded resolution directories without resolving or adopting locks.

Python 3.11+ is required for tomllib. Identity values must come from independently
selected workflow runs, not from the downloaded manifest itself.
"""
import argparse
import hashlib
import json
from pathlib import Path
import tomllib


def inspect(directory, commit, run_id):
    directory = Path(directory)
    raw = (directory / 'Cargo.lock').read_bytes()
    manifest = json.loads((directory / 'resolution.json').read_text(encoding='utf-8'))
    digest = hashlib.sha256(raw).hexdigest()
    if (manifest.get('schema') != 1 or manifest.get('commit') != commit
            or manifest.get('run_id') != run_id or manifest.get('cargo_lock_sha256') != digest):
        raise ValueError(f'{directory}: resolution identity or digest mismatch')
    tools = manifest.get('tools')
    if not isinstance(tools, dict) or any(not isinstance(tools.get(k), str) or not tools[k].strip()
                                          for k in ('cargo', 'rustc')):
        raise ValueError(f'{directory}: missing tool identities')
    lock = tomllib.loads(raw.decode('utf-8'))
    packages = lock.get('package')
    if lock.get('version') not in (3, 4) or not isinstance(packages, list) or not packages:
        raise ValueError(f'{directory}: unsupported or empty lock')
    graph = {}
    for package in packages:
        name, version = package.get('name'), package.get('version')
        source = package.get('source', '')
        checksum = package.get('checksum', '')
        dependencies = package.get('dependencies', [])
        if (not all(isinstance(v, str) for v in (name, version, source, checksum))
                or not name or not version or not isinstance(dependencies, list)
                or not all(isinstance(d, str) for d in dependencies)):
            raise ValueError(f'{directory}: malformed package')
        key = (name, version, source)
        if key in graph:
            raise ValueError(f'{directory}: duplicate package identity')
        graph[key] = {'checksum': checksum, 'dependencies': sorted(dependencies)}
    return {'sha256': digest, 'commit': commit, 'run_id': run_id, 'tools': tools}, graph


def compare(inputs, commit):
    records, graphs = {}, {}
    for label, directory, run_id in inputs:
        if label in records:
            raise ValueError('duplicate platform label')
        records[label], graphs[label] = inspect(directory, commit, run_id)
    if len(records) < 2:
        raise ValueError('at least two independent platform inputs required')
    labels = list(records)
    reference = graphs[labels[0]]
    differences = []
    for label in labels[1:]:
        graph = graphs[label]
        for key in sorted(reference.keys() | graph.keys()):
            if reference.get(key) != graph.get(key):
                differences.append({'platform': label, 'package': list(key),
                                    'reference': reference.get(key), 'observed': graph.get(key)})
    return {'schema': 1, 'reference': labels[0], 'inputs': records,
            'identical_package_graphs': not differences, 'differences': differences,
            'scope': 'Review aid only; no Cargo validation, source audit or reproducibility certification'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--input', nargs=3, action='append', required=True,
                        metavar=('PLATFORM', 'DIRECTORY', 'RUN_ID'))
    args = parser.parse_args()
    try:
        report = compare(args.input, args.commit)
    except (OSError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f'Resolution review refused: {error}\n')
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report['identical_package_graphs'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
