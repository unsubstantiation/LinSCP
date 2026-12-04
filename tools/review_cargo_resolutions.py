#!/usr/bin/env python3
"""Compare downloaded resolution directories without resolving or adopting locks.

Python 3.11+ is required for tomllib. Identity values must come from independently
selected workflow runs, not from the downloaded manifest itself.
"""
import argparse
import hashlib
import json
import re
import stat
from urllib.parse import urlsplit, parse_qsl
from pathlib import Path
import tomllib



MAX_LOCK_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
HEX256 = re.compile(r'[0-9a-f]{64}\Z')
DEPENDENCY = re.compile(r'([^ ()]+)(?: ([^ ()]+))?(?: \(([^()]+)\))?\Z')


def bounded_read(path, limit):
    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError('resolution review requires ordinary non-symlink inputs')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('resolution review input exceeds its size bound')
    return data


def validate_source(source, checksum):
    if not source:
        if checksum:
            raise ValueError('source-less package must not claim a registry checksum')
        return
    kind, separator, url = source.partition('+')
    if not separator or kind not in ('registry', 'sparse', 'git'):
        raise ValueError('unrecognized package source; review with Cargo')
    parsed = urlsplit(url)
    if (parsed.password is not None or
            (parsed.username is not None and parsed.scheme != 'ssh') or
            any(key not in ('branch', 'tag', 'rev') for key, _ in parse_qsl(parsed.query))):
        raise ValueError('credential-bearing or unsupported source URL; do not persist review output')
    if parsed.scheme not in ('https', 'ssh', 'file', 'http') or (parsed.scheme != 'file' and not parsed.hostname):
        raise ValueError('unsupported package source URL')
    if kind in ('registry', 'sparse'):
        if not HEX256.fullmatch(checksum):
            raise ValueError('registry package requires a canonical SHA-256 checksum')
    elif not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', parsed.fragment):
        raise ValueError('Git source must pin a complete commit hash')
    elif checksum:
        raise ValueError('Git package must not claim a registry checksum')


def validate_edges(graph):
    by_name = {}
    for key in graph:
        by_name.setdefault(key[0], []).append(key)
    for package in graph.values():
        dependencies = package['dependencies']
        if len(dependencies) != len(set(dependencies)):
            raise ValueError('duplicate dependency reference')
        for dependency in dependencies:
            match = DEPENDENCY.fullmatch(dependency)
            if not match:
                raise ValueError('malformed dependency reference')
            name, version, source = match.groups()
            candidates = [key for key in by_name.get(name, [])
                          if (version is None or key[1] == version)
                          and (source is None or key[2] == source)]
            if len(candidates) != 1:
                raise ValueError('dangling or ambiguous dependency reference')


def source_review(graph):
    findings = []
    for (name, version, source), package in sorted(graph.items()):
        if not source:
            kind, review = 'workspace_or_path', 'Review local source and workspace membership'
        elif source.startswith('git+'):
            kind, review = 'git', 'Review pinned revision, source ownership, license and security'
        else:
            kind = 'registry'
            official = source in ('registry+https://github.com/rust-lang/crates.io-index',
                                  'sparse+https://index.crates.io/')
            review = ('Review license and security; checksum is not an audit' if official else
                      'Review alternate registry trust, license and security')
        findings.append({'package': [name, version, source], 'kind': kind,
                         'checksum': package['checksum'], 'required_review': review,
                         'insecure_or_local_transport': bool(source) and urlsplit(source.partition('+')[2]).scheme in ('http', 'file')})
    return findings


def inspect(directory, commit, run_id):
    directory = Path(directory)
    raw = bounded_read(directory / 'Cargo.lock', MAX_LOCK_BYTES)
    manifest = json.loads(bounded_read(directory / 'resolution.json', MAX_MANIFEST_BYTES))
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
        if not isinstance(package, dict):
            raise ValueError('malformed package table')
        name, version = package.get('name'), package.get('version')
        source = package.get('source', '')
        checksum = package.get('checksum', '')
        dependencies = package.get('dependencies', [])
        if (not all(isinstance(v, str) for v in (name, version, source, checksum))
                or not name or not version or not isinstance(dependencies, list)
                or not all(isinstance(d, str) for d in dependencies)):
            raise ValueError(f'{directory}: malformed package')
        validate_source(source, checksum)
        key = (name, version, source)
        if key in graph:
            raise ValueError(f'{directory}: duplicate package identity')
        graph[key] = {'checksum': checksum, 'dependencies': sorted(dependencies)}
    validate_edges(graph)
    return {'sha256': digest, 'commit': commit, 'run_id': run_id, 'tools': tools}, graph


def compare(inputs, commit):
    records, graphs, directories = {}, {}, set()
    for label, directory, run_id in inputs:
        canonical = Path(directory).resolve()
        if canonical in directories:
            raise ValueError('same artifact directory cannot stand for multiple platform inputs')
        directories.add(canonical)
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
            'identical_lock_bytes': len({record['sha256'] for record in records.values()}) == 1,
            'identical_tool_versions': all(record['tools'] == records[labels[0]]['tools'] for record in records.values()),
            'source_review': {label: source_review(graph) for label, graph in graphs.items()},
            'adoption_approved': False,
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
