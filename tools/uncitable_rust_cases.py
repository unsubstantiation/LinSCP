#!/usr/bin/env python3
"""Which Rust cases the parity ledger cannot cite.

A ledger row cites a case through `CASE_SOURCES` in
`tools/check_upstream_parity.py`: a suite key names a file, and the row's
`checks` names a case in it. A test in a file no key names can run in every job
and still never appear in the ledger, which makes the ledger understate real
coverage and makes a row with no case indistinguishable from a row whose case is
uncitable.

This tool counts both halves against the tree and says which files would need a
key. It runs no tests and claims no coverage: citing a case is a different act
from running it.

    python3 tools/uncitable_rust_cases.py            # totals and the biggest files
    python3 tools/uncitable_rust_cases.py --all      # every uncitable file
"""

import argparse
import collections
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import check_upstream_parity as parity  # noqa: E402

# The attribute, not a mention of one: the same shape check_ci_test_execution.py
# counts, so the two tools cannot disagree about what a test is.
ATTRIBUTE = re.compile(r"#\[(?:tokio::)?test\b")
# `fn name(` follows the attribute, possibly after more attributes or a comment.
FUNCTION = re.compile(r"(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(")


def cases_in(text):
    """Names of the test functions in one file, in source order.

    A comment that mentions `#[test]` is not a case, and several files explain
    the attribute in their header. Whole-line comments are dropped before the
    scan; that is enough for Rust, where the attribute is never continued across
    a comment.
    """
    code = "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith("//"))
    names = []
    for match in ATTRIBUTE.finditer(code):
        tail = code[match.end():match.end() + 400]
        function = FUNCTION.search(tail)
        if function:
            names.append(function.group(1))
    return names


def crate_of(relative):
    parts = pathlib.PurePosixPath(relative).parts
    if len(parts) > 1 and parts[0] == "crates":
        return parts[1]
    return parts[0] if parts else "?"


def survey(citable_files):
    citable = []
    uncitable = collections.defaultdict(list)
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        relative = path.relative_to(ROOT).as_posix()
        names = cases_in(path.read_text(encoding="utf-8", errors="replace"))
        if not names:
            continue
        if relative in citable_files:
            citable.extend(names)
        else:
            uncitable[relative].extend(names)
    return citable, uncitable


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--all", action="store_true", help="list every uncitable file")
    parser.add_argument("--limit", type=int, default=10, help="files to show (default 10)")
    args = parser.parse_args(argv)

    citable_files = {path.replace("\\", "/") for path in parity.CASE_SOURCES.values()
                     if path.startswith("crates/")}
    citable, uncitable = survey(citable_files)

    total = len(citable) + sum(len(v) for v in uncitable.values())
    print(f"{total} Rust test cases in crates/: {len(citable)} in a file a row can cite, "
          f"{sum(len(v) for v in uncitable.values())} in {len(uncitable)} files with no suite key")

    by_crate = collections.Counter()
    for relative, names in uncitable.items():
        by_crate[crate_of(relative)] += len(names)
    if by_crate:
        print("uncitable by crate: " + ", ".join(f"{name} {count}"
                                                 for name, count in by_crate.most_common()))

    ranked = sorted(uncitable.items(), key=lambda item: (-len(item[1]), item[0]))
    shown = ranked if args.all else ranked[:args.limit]
    if shown:
        print("")
        print("files that would need a key to be citable:")
        for relative, names in shown:
            print(f"  {len(names):3d}  {relative}")

    # A key that names a file with no test in it is a promise the file cannot
    # keep, the same way a key naming a missing file was.
    empty = sorted(path for path in citable_files
                   if (ROOT / path).is_file() and not cases_in((ROOT / path).read_text(
                       encoding="utf-8", errors="replace")))
    if empty:
        print("")
        print("suite keys whose file holds no test case:")
        for path in empty:
            print(f"  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
