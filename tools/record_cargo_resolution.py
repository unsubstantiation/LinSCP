#!/usr/bin/env python3
"""Preserve an existing Cargo resolution; never generate or change a lockfile."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def record(root, output, *, commit, run_id, tools):
    data = (root / 'Cargo.lock').read_bytes()
    if not data:
        raise ValueError('Cargo.lock is empty')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'Cargo.lock').write_bytes(data)
    manifest = {
        'schema': 1, 'commit': commit, 'run_id': run_id,
        'cargo_lock_sha256': hashlib.sha256(data).hexdigest(),
        'tools': tools,
        'scope': 'Observed dependency resolution, not reproducible-build certification',
    }
    (output / 'resolution.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return manifest


def main():
    root = Path(__file__).resolve().parents[1]
    tools = {name: subprocess.check_output([name, '--version'], text=True).strip()
             for name in ('cargo', 'rustc')}
    record(root, root / 'target/dependency-resolution',
           commit=os.environ['GITHUB_SHA'], run_id=os.environ['GITHUB_RUN_ID'], tools=tools)
    return 0


if __name__ == '__main__':
    sys.exit(main())
