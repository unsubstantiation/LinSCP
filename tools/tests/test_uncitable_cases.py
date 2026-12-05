"""The uncitable-case survey has to agree with the tree it reads.

`tools/uncitable_rust_cases.py` exists because the ledger can only cite cases in
files a suite key names: a test elsewhere runs in every job and can never appear
in a row. The survey is only worth having if it counts the same tests the
workflow gate counts and if a key cannot name a file that holds none.
"""

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import check_upstream_parity as parity  # noqa: E402
import uncitable_rust_cases as survey  # noqa: E402


class UncitedCaseSurveyTest(unittest.TestCase):
    def test_it_counts_an_attribute_not_a_mention(self):
        text = """
        // a #[test] in a comment is not a case
        #[test]
        fn real_case() {}
        #[tokio::test]
        async fn async_case() {}
        fn helper() {}
        """
        self.assertEqual(survey.cases_in(text), ["real_case", "async_case"])

    def test_every_suite_key_names_a_file_with_a_case_in_it(self):
        # A key naming a file that holds no test can never be cited: the checker
        # would look for a case that is not there. `gui-cli-host` named
        # `crates/sshboss-tauri/src/main.rs` for a year, no platform listed it and
        # no row cited it, so nothing failed.
        for suite, relative in sorted(parity.CASE_SOURCES.items()):
            path = ROOT / relative
            self.assertTrue(path.is_file(), f"{suite} names a file that is not in the tree")
            if not relative.startswith("crates/"):
                continue  # Python, JS and Kotlin suites name cases differently.
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertTrue(survey.cases_in(text),
                            f"{suite} names {relative}, which holds no Rust test case")

    def test_the_survey_partitions_the_tree_exactly(self):
        citable_files = {path.replace("\\", "/") for path in parity.CASE_SOURCES.values()
                         if path.startswith("crates/")}
        citable, uncitable = survey.survey(citable_files)
        on_disk = 0
        for path in (ROOT / "crates").rglob("*.rs"):
            on_disk += len(survey.cases_in(path.read_text(encoding="utf-8", errors="replace")))
        self.assertEqual(len(citable) + sum(len(names) for names in uncitable.values()),
                         on_disk,
                         "the survey lost or double-counted a case")
        overlap = citable_files & set(uncitable)
        self.assertEqual(overlap, set(),
                         "a citable file was also reported as uncitable")


if __name__ == "__main__":
    unittest.main()
