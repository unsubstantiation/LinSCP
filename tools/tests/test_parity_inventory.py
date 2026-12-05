"""Validate the inventory checker, including intentionally failing gates."""
import json
import copy
import contextlib
import io
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import check_upstream_parity as checker
from check_upstream_parity import (check_capabilities, check_verification,
                                   matrix_report, upstream_commands)


class InventoryTests(unittest.TestCase):
    def test_development_triage_covers_each_gap_once_without_promoting_it(self):
        inventory = json.loads((ROOT / 'docs/upstream-parity.json').read_text(encoding='utf-8'))
        gap_ids = {row['id'] for row in inventory['capabilities'] if row['status'] != 'verified'}
        triage = (ROOT / 'docs/feature-development-triage.md').read_text(encoding='utf-8')
        import re
        documented = re.findall(r'^\| \[`([^`]+)`\]', triage, re.MULTILINE)
        self.assertEqual(set(documented), gap_ids)
        self.assertEqual(len(documented), len(gap_ids))
        # Three retirements describe a surface or a promise this distribution
        # does not make, rather than a gap: desktop.launcher-prefix and
        # platform.prefix-lookup are a lookup for a separate core that does not
        # exist, and automation.upstream-xml-compatibility is a format promise
        # withdrawn when the XML log took SSHBoss's own namespace.
        # Each names the rows that carry the behaviour which does exist, so
        # retiring one is a decision a reviewer can check, not a deletion. The
        # four automation interfaces and transfer.curl-progress left this set
        # once the local automation channel and the terminal's transfer strip
        # existed; they are partial now, and their gap is evidence.
        self.assertEqual(sum(row['status'] == 'missing' for row in inventory['capabilities']), 3)
        for row in inventory['capabilities']:
            if row['status'] == 'missing':
                self.assertIn(f'`{row["id"]}`', triage)
                self.assertIn('Out of scope', next(line for line in triage.splitlines() if f'`{row["id"]}`' in line))

    def test_audited_plan_distinguishes_existing_code_and_missing_evidence(self):
        inventory = json.loads((ROOT / 'docs/upstream-parity.json').read_text(encoding='utf-8'))
        rows = {row['id']: row for row in inventory['capabilities']}
        gss = rows['security.gssapi-and-tunnels']
        self.assertEqual(gss['status'], 'partial')
        self.assertIn('SSPI', gss['notes'])
        self.assertIn('retired', gss['notes'])
        self.assertIn('existing Windows SSPI provider', ' '.join(gss['acceptance']))
        self.assertNotIn('GSSAPI-enabled libssh', ' '.join(gss['acceptance']))
        desktop = rows['desktop.remote']
        self.assertEqual(desktop['status'], 'partial')
        self.assertIn('existing experimental X2Go', ' '.join(desktop['acceptance']))
        self.assertIn('no longer advertises an unimplemented embedded RDP fallback', desktop['gap'])
        drop = rows['gui.native-path-drop']
        self.assertIn('tools/prepare_android_project.py', drop['source'])
        self.assertIn('existing generated Android', ' '.join(drop['acceptance']))
        self.assertTrue((ROOT / 'tools/prepare_android_project.py').read_text(encoding='utf-8').find('android.intent.action.SEND_MULTIPLE') >= 0)

    def test_literal_and_constant_registrations(self):
        script = 'FCommands->Register(L"get", x); FCommands->Register(EXIT_COMMAND, x);'
        header = '#define EXIT_COMMAND L"exit"'
        self.assertEqual(upstream_commands(script, header), {"get", "exit"})

    def test_fail_if_source_not_recognized(self):
        with self.assertRaises(ValueError):
            upstream_commands("not a script source file", "")
        with self.assertRaises(KeyError):
            upstream_commands("FCommands->Register(NEW_COMMAND, x);", "")

    def test_full_gate_fails_for_current_gaps(self):
        result = subprocess.run([sys.executable, str(ROOT / "tools/check_upstream_parity.py"),
                                 "--require-full"], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Full parity gate failed", result.stderr)

    def test_command_drift_detection(self):
        names = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))["commands"]
        script = "\n".join(f'FCommands->Register(L"{name}", x);' for name in names)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "Script.cpp"
            header = pathlib.Path(tmp) / "Script.h"
            header.write_text("", encoding='utf-8')
            args = [sys.executable, str(ROOT / "tools/check_upstream_parity.py"),
                    "--upstream-script", str(path), "--upstream-header", str(header)]
            path.write_text(script, encoding='utf-8')
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            path.write_text(script + '\nFCommands->Register(L"newcommand", x);', encoding='utf-8')
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Untracked upstream command: newcommand", result.stderr)
            path.write_text(script.replace('FCommands->Register(L"get", x);', ''), encoding='utf-8')
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Command no longer registered upstream: get", result.stderr)

    def test_requires_both_files(self):
        result = subprocess.run([sys.executable, str(ROOT / "tools/check_upstream_parity.py"),
                                 "--upstream-script", "unused.cpp"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Supply both", result.stderr)


    def ledger_errors(self, entries, platforms=None, policy="cite evidence"):
        """Run just the verification rules over a fabricated inventory.

        The fabricated ledger has two platforms on purpose: SSHBoss ships on
        Linux alone, but the rule under test is the general one - an entry
        called verified has to cite every platform the ledger names - and a
        single-platform fixture could not tell that rule apart from 'cite
        anything'.
        """
        if platforms is None:
            platforms = {
                "linux": {"how": "make check", "date": "2026-10-14",
                          "suites": {"unit": "the C++ checks",
                                     "manual": "by hand, with the commands"}},
                "bsd": {"how": "ctest", "date": "2026-10-14",
                        "suites": {"unit": "the C++ checks"}},
            }
        errors = []
        check_verification({"verification": {"policy": policy,
                                             "platforms": platforms}},
                           entries, errors)
        return errors

    def test_verified_needs_evidence_from_every_platform(self):
        entry = {"name": "get", "status": "verified", "notes": "works"}
        self.assertTrue(any("cites no evidence" in e for e in
                            self.ledger_errors([entry])))
        entry["verified_on"] = {"linux": ["unit"]}
        errors = self.ledger_errors([entry])
        self.assertTrue(any("without evidence from: bsd" in e for e in errors))
        entry["verified_on"]["bsd"] = ["unit"]
        self.assertEqual(self.ledger_errors([entry]), [])

    def test_cited_suites_have_to_exist(self):
        """'manual' evidence exists on Linux only, so citing it for the second
        platform of the fabricated ledger is a claim nobody can reproduce."""
        entry = {"name": "put", "status": "partial", "notes": "works",
                 "verified_on": {"linux": ["unit"], "bsd": ["manual"]}}
        errors = self.ledger_errors([entry])
        self.assertTrue(any("'bsd' has no suite 'manual'" in e for e in errors))

        entry["verified_on"] = {"linux": ["unit"], "bsd": []}
        self.assertTrue(any("names no suite" in e for e in self.ledger_errors([entry])))
        entry["verified_on"] = {"linux": ["unit"], "beos": ["unit"]}
        self.assertTrue(any("unknown platform" in e for e in self.ledger_errors([entry])))

    def test_an_evidence_ledger_has_to_be_readable(self):
        """A platform that does not say how it produces evidence cannot be
        cited, so the record itself is checked."""
        errors = self.ledger_errors([], platforms={
            "linux": {"how": "", "date": "14/10/2026", "suites": {}}})
        self.assertTrue(any("'linux' has no 'how'" in e for e in errors), errors)
        self.assertTrue(any("is not YYYY-MM-DD" in e for e in errors), errors)
        self.assertTrue(any("lists no test suites" in e for e in errors), errors)

        errors = self.ledger_errors([], platforms={
            "linux": {"how": "make check", "date": "2026-10-14",
                      "suites": {"unit": ""}}})
        self.assertTrue(any("is not described" in e for e in errors), errors)

        self.assertTrue(any("'verification.policy' is empty" in e for e in
                            self.ledger_errors([], policy="")),
                        "a ledger with no policy is not a rule")
        self.assertTrue(any("no 'verification' block" in e for e in
                            self.ledger_errors_no_block()),
                        "a missing ledger has to be an error, not a pass")

    def ledger_errors_no_block(self):
        errors = []
        check_verification({}, [{"name": "get", "status": "verified",
                                 "notes": "works"}], errors)
        return errors

    def test_verified_cannot_cite_a_suite_that_does_not_run_there(self):
        """A suite flagged not runnable executes no case on that platform, so a
        verified entry may not cite it there. A partial entry may: that is how
        the ledger records which cases would cover it once the suite runs."""
        platforms = {
            "linux": {"how": "make check", "date": "2026-10-14",
                      "suites": {"unit": "the C++ checks"},
                      "not_runnable": {"unit": "no build target"}},
            "bsd": {"how": "ctest", "date": "2026-10-14",
                    "suites": {"unit": "the C++ checks"}},
        }
        verified = {"name": "get", "status": "verified", "notes": "works",
                    "verified_on": {"linux": ["unit"], "bsd": ["unit"]}}
        errors = self.ledger_errors([verified], platforms=platforms)
        self.assertTrue(any("'linux' suite 'unit'" in error and
                            "does not run" in error for error in errors),
                        errors)
        partial = dict(verified, status="partial")
        self.assertEqual(self.ledger_errors([partial], platforms=platforms), [])

    def test_not_runnable_flags_have_to_point_at_listed_suites(self):
        errors = self.ledger_errors(
            [], platforms={"linux": {"how": "make check", "date": "2026-10-14",
                                     "suites": {"unit": "the C++ checks"},
                                     "not_runnable": {"ghost": "no such suite",
                                                      "unit": ""}}})
        self.assertTrue(any("flags an unlisted suite" in error for error in errors),
                        errors)
        self.assertTrue(any("without a reason" in error for error in errors),
                        errors)

    def test_every_platform_citation_names_a_checked_suite(self):
        """Windows and Android are validated against the named cases the same
        way Linux is: a platform may cite a subset, but never a suite the row
        never names, and a named suite has to be cited somewhere."""
        base = {"id": "sftp.example", "area": "SFTP", "status": "verified",
                "notes": "A narrowly checked behavior",
                "source": ["crates/sshboss-proto/src/sftp.rs"],
                "checks": {"live-sftp": ["test_open_with_a_wrong_password_is_refused"]},
                "verified_on": {"linux": ["live-sftp"]}}
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}],
                            "capabilities": [base]}, errors)
        self.assertEqual(errors, [])
        row = dict(base, verified_on={"linux": ["live-sftp"],
                                      "windows": ["live-sftp", "unit"]})
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}],
                            "capabilities": [row]}, errors)
        self.assertTrue(any("verified_on.windows names suites without named "
                            "cases" in error for error in errors), errors)
        row = dict(
            base,
            checks={"live-sftp": ["test_open_with_a_wrong_password_is_refused"],
                    "unit": ["TestScpHeaderNamesCannotTraverse"]},
            verified_on={"linux": ["live-sftp", "unit"],
                         "windows": ["live-sftp"]})
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}],
                            "capabilities": [row]}, errors)
        self.assertEqual(errors, [])
        row = dict(row, verified_on={"linux": ["live-sftp"],
                                     "windows": ["live-sftp"]})
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}],
                            "capabilities": [row]}, errors)
        self.assertTrue(any("cited by no platform" in error for error in errors),
                        errors)

    def test_capability_matrix_cannot_lose_areas_or_invent_evidence(self):
        valid = {"id": "sftp.example", "area": "SFTP", "status": "verified",
                 "notes": "A narrowly checked behavior", "source": ["crates/sshboss-proto/src/sftp.rs"],
                 "checks": {"live-sftp": ["test_open_with_a_wrong_password_is_refused"]},
                 "verified_on": {"linux": ["live-sftp"]}}
        inventory = {"features": [{"name": "SFTP"}],
                     "capabilities": [valid]}
        errors = []
        self.assertEqual(check_capabilities(inventory, errors), [valid])
        self.assertEqual(errors, [])
        for changes, expected in (
                ({"id": "oops"}, "Invalid capability id"),
                ({"area": "made-up"}, "unknown feature area"),
                ({"source": ["../../etc/passwd"]}, "implementation source does not exist"),
                ({"checks": {"live-sftp": ["test_a_made_up_test"]}},
                 "has no test case"),
                ({"checks": {"script": ["test_batch_modes"]}},
                 "names suites without named cases"),
                ({"checks": {}}, "verified without a test case"),
                ({"status": "partial", "checks": {}, "verified_on": {}},
                 "needs a concrete gap"),
                ({"status": "missing", "gap": "implement this"},
                 "missing yet names an implementation")):
            with self.subTest(changes=changes):
                row = dict(valid, **changes)
                errors = []
                check_capabilities({"features": [{"name": "SFTP"}],
                                    "capabilities": [row]}, errors)
                self.assertIn(expected, " | ".join(errors))
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}, {"name": "SCP"}],
                            "capabilities": [valid, dict(valid)]}, errors)
        self.assertTrue(any("Duplicate capability id" in error for error in errors))
        self.assertTrue(any("Feature area has no capability rows: SCP" in error
                            for error in errors))
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}]}, errors)
        self.assertIn("Inventory has no capability matrix", errors)

    def test_pinned_gaps_cannot_be_deleted_to_fake_full_parity(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        for capability in ("dav.locks", "gui.local-to-local", "sessions.workspaces"):
            with self.subTest(capability=capability):
                candidate = copy.deepcopy(inventory)
                candidate["capabilities"] = [row for row in candidate["capabilities"]
                                             if row["id"] != capability]
                errors = []
                check_capabilities(candidate, errors)
                self.assertIn("Pinned upstream gap was dropped from the inventory: " + capability,
                              errors)

    def test_baseline_review_is_recorded_with_evidence(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        upstream = inventory["upstream"]
        self.assertEqual(upstream["commit"],
                         upstream["latest_command_review"]["commit"])
        review = upstream["behavioral_drift_review"]
        self.assertGreater(review["compared_commits"], 0)
        self.assertTrue(review["relevant_changes"])
        evidence = set()
        for row in inventory["capabilities"]:
            for suite, cases in row.get("checks", {}).items():
                evidence.update("%s: %s" % (suite, case) for case in cases)
        for change in review["relevant_changes"]:
            self.assertRegex(change["commit"], r"^[0-9a-f]{40}$")
            self.assertTrue(change["evidence"])
            self.assertTrue(change["sshboss"])
            for item in change["evidence"]:
                self.assertIn(item, evidence)

    def test_pinned_gap_guard_survives_a_baseline_update(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        inventory["upstream"]["commit"] = "f" * 40
        candidate = copy.deepcopy(inventory)
        candidate["capabilities"] = [row for row in candidate["capabilities"]
                                     if row["id"] != "dav.locks"]
        errors = []
        check_capabilities(candidate, errors)
        self.assertIn("Pinned upstream gap was dropped from the inventory: dav.locks",
                      errors)

    def test_every_dispatcher_name_is_in_exactly_one_group(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        dispatched = checker.command_table((ROOT / "crates/sshboss-engine/src/script.rs").read_text(encoding='utf-8'))
        errors = []
        checker.check_command_coverage(inventory, dispatched, errors)
        self.assertEqual(errors, [])
        for change, expected in [
                (lambda j: j['sshboss_additions'][0]['commands'].append('open'), 'multiple ledger groups'),
                (lambda j: j['sshboss_additions'][0]['commands'].append('imaginary'), 'no dispatcher'),
                (lambda j: j['sshboss_additions'].pop(), 'absent from inventory'),
                (lambda j: j['sshboss_additions'][0].pop('commands'), 'explicit command names')]:
            candidate = copy.deepcopy(inventory)
            change(candidate)
            errors = []
            checker.check_command_coverage(candidate, dispatched, errors)
            self.assertIn(expected, ' | '.join(errors))

    def test_area_status_cannot_hide_known_gaps(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        errors = []
        checker.check_feature_rollups(inventory, errors)
        self.assertEqual(errors, [])
        next(f for f in inventory['features']
             if f['name'] == 'Security/authentication')['status'] = 'verified'
        checker.check_feature_rollups(inventory, errors)
        self.assertIn('verified area has tracked gaps', ' | '.join(errors))

    def test_every_gap_has_acceptance_criteria_and_appears_in_plan(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        plan = checker.plan_report(inventory)
        self.assertEqual((ROOT / 'docs/remaining-parity-plan.md').read_text(encoding='utf-8'), plan)
        for row in inventory['capabilities']:
            if row['status'] == 'verified':
                self.assertNotIn('## ' + row['id'] + '\n', plan)
            else:
                self.assertIn('## ' + row['id'] + '\n', plan)
                self.assertTrue(row['acceptance'])
                for value in (None, [], [' ']):
                    candidate = copy.deepcopy(inventory)
                    next(r for r in candidate['capabilities'] if r['id'] == row['id'])['acceptance'] = value
                    errors = []
                    check_capabilities(candidate, errors)
                    self.assertIn('needs acceptance criteria', ' | '.join(errors))

    def test_complete_report_contains_all_ledger_sections_and_source_links(self):
        inventory = json.loads((ROOT / 'docs/upstream-parity.json').read_text(encoding='utf-8'))
        report = matrix_report(inventory)
        for name in inventory['commands']:
            self.assertIn('| `' + name + '` |', report)
        for addition in inventory['sshboss_additions']:
            self.assertIn(addition['name'], report)
        for row in inventory['capabilities']:
            self.assertIn('| `' + row['id'] + '` |', report)
            for path in row.get('source', []):
                self.assertIn('(../' + path + ')', report)
        self.assertIn('UnitTest.cpp#L', report)
        self.assertIn('LiveSftpTest.py#L', report)
        self.assertIn('Evidence suite registry', report)

    def test_gap_plan_drift_fails_the_default_check(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            plan = pathlib.Path(tmp) / 'plan.md'
            plan.write_text('stale plan', encoding='utf-8')
            error_output = io.StringIO()
            with mock.patch.object(checker, 'PLAN_REPORT', plan), \
                 mock.patch.object(sys, 'argv', ['check_upstream_parity.py']), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(error_output):
                self.assertEqual(checker.main(), 1)
            self.assertIn('out of date', error_output.getvalue())

    def test_verified_rows_cite_only_suites_that_run_where_they_are_cited(self):
        """The B-suite triage guarantee: a verified row's citations are suites
        that execute on the citing platform, naming only checked cases."""
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        platforms = inventory["verification"]["platforms"]
        entries = (list(inventory["commands"].values()) + inventory["features"] +
                   inventory.get("sshboss_additions", []) +
                   inventory["capabilities"])
        for entry in entries:
            if entry["status"] != "verified":
                continue
            label = entry.get("name") or entry.get("id") or "?"
            for platform, cited in entry["verified_on"].items():
                flagged = platforms[platform].get("not_runnable", {})
                for suite in cited:
                    self.assertNotIn(
                        suite, flagged,
                        label + ": verified on " + platform + " via " + suite +
                        ", which does not run there")
            if "checks" in entry:
                checked = set(entry["checks"])
                for platform, cited in entry["verified_on"].items():
                    self.assertLessEqual(
                        set(cited), checked,
                        label + ": " + platform +
                        " cites suites with no named cases")

    def test_a_cited_case_must_be_a_test_and_not_merely_a_function(self):
        """A helper whose name reads like a case is not a case.

        gui.remote-delete cited `exercise_remote_delete` for a while. It takes
        arguments and returns a future - it is a helper called from
        live_webdav_gui_upload_download - but it matches a bare `fn` lookup, so
        the gate accepted it. The lookup now requires a test attribute.
        """
        import re
        source = ("#[cfg(target_os = \"linux\")]\n"
                  "#[tokio::test]\n"
                  "async fn real_case() { }\n"
                  "\n"
                  "async fn helper_taking_arguments(svc: &u8, id: u64) { }\n")

        def cited(name):
            return re.search(
                r"#\[(?:tokio::)?test[^\]]*\]"
                r"(?:\s*(?://[^\n]*|#\[[^\]]*\]))*"
                r"\s*(?:async\s+)?fn\s+" + re.escape(name) + r"\s*\(", source)

        self.assertIsNotNone(cited("real_case"), "a #[tokio::test] fn is a case")
        self.assertIsNone(cited("helper_taking_arguments"),
                          "a plain fn is not a case, however much it reads like one")

    def test_the_suite_registry_marks_what_does_not_run(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        report = matrix_report(inventory)
        platforms = inventory["verification"]["platforms"]
        flagged = sum(len(record.get("not_runnable", {}))
                      for record in platforms.values())
        self.assertGreater(flagged, 0)
        self.assertEqual(report.count("Not runnable on"), flagged)
        # The suites the audit found unrunnable are flagged on every platform.
        # The Python GUI suites and `live-desktop` are absent: they drove the
        # retired HTTP host and its `sshboss_gui` shim, so they no longer exist
        # to be runnable or not.
        for suite in ("unit", "script", "live-sftp", "live-scp", "live-s3",
                      "live-dav", "live-curl", "live-tunnel"):
            for platform, record in platforms.items():
                self.assertIn(suite, record.get("not_runnable", {}),
                              suite + " reads as runnable on " + platform)

    def test_a_suite_that_runs_nowhere_can_only_be_a_pointer(self):
        """A citation is a claim that a suite ran somewhere.

        Eight registered suites are flagged not runnable on every platform the
        ledger ships on: the retired C++ and Python-CLI harnesses and the seven
        argv-driven `live-*` suites, which all need a `sshboss` binary this
        GUI-only distribution does not build. A row may still name their cases -
        that is how the ledger records what would cover it once a suite runs
        again - but its own text has to say the case never ran, because the
        generated plan prints the citation next to the notes and a reader cannot
        tell a pointer from evidence any other way.
        """
        import re
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        platforms = inventory["verification"]["platforms"]
        registered = set().union(*(set(record["suites"]) for record in platforms.values()))
        dead = {suite for suite in registered
                if all(suite in record.get("not_runnable", {}) or suite not in record["suites"]
                       for record in platforms.values())}
        self.assertEqual(sorted(dead), ["live-curl", "live-dav", "live-s3", "live-scp",
                                        "live-sftp", "live-tunnel", "script", "unit"])
        entries = (list(inventory["commands"].values()) + inventory["features"] +
                   inventory.get("sshboss_additions", []) + inventory["capabilities"])
        citing = 0
        for entry in entries:
            label = entry.get("name") or entry.get("id") or "?"
            cited = sorted(set(entry.get("checks", {})) & dead)
            if not cited:
                continue
            citing += 1
            self.assertTrue(
                re.search(r"pointer|not evidence|no runnable evidence|"
                          r"no platform has runnable evidence", str(entry.get("notes", ""))),
                label + " cites " + ", ".join(cited) + ", which run nowhere, "
                "without saying so in its own notes")
        self.assertGreaterEqual(citing, 8, "the retired suites stopped being cited at all")

    def test_the_kerberos_citation_points_at_a_step_the_job_really_runs(self):
        """A run number is not a citation, and the fixture that earned it exists.

        `security.gssapi-and-tunnels` used to record its live GSSAPI evidence as
        a GitHub Actions run number while citing three suites that run nowhere.
        The fixture behind that number is still in the tree and still runs -
        tools/live_kerberos_ci.sh builds a disposable loopback MIT realm and an
        OpenSSH server that accepts GSSAPI only, then runs the `#[ignore]`d case
        with --ignored - so it is a suite like any other, on Linux alone: the
        test file is `#![cfg(target_os = "linux")]` and no Windows or Android
        step builds the fixture.
        """
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        row = next(r for r in inventory["capabilities"]
                   if r["id"] == "security.gssapi-and-tunnels")
        self.assertEqual(row["checks"]["engine-kerberos"],
                         ["live_kerberos_authentication_and_delegation"])
        self.assertIn("engine-kerberos", row["verified_on"]["linux"])
        platforms = inventory["verification"]["platforms"]
        for platform in ("windows", "android"):
            self.assertNotIn("engine-kerberos", row["verified_on"][platform])
            self.assertIn("engine-kerberos", platforms[platform]["not_runnable"],
                          platform + " compiles or skips the case, so say so")
        self.assertIn("live_kerberos_ci.sh", platforms["linux"]["how"])
        # The step is what makes the case evidence: without it the case is
        # #[ignore]d and every job skips it.
        workflow = (ROOT / ".github/workflows/debian-build.yml").read_text(encoding='utf-8')
        self.assertIn("tools/live_kerberos_ci.sh", workflow)
        script = (ROOT / "tools/live_kerberos_ci.sh").read_text(encoding='utf-8')
        self.assertIn("--ignored", script)
        self.assertIn("--test live_kerberos", script)

    def test_the_server_monitor_row_separates_the_fixture_from_the_server(self):
        """The monitor ships, so its row exists and its gap is the missing run.

        Nothing in the ledger tracked the multi-server monitor until chunk 9:
        the display, its four routes, the fixed read-only probe and the
        `monitor.json` the backup bundle carries all existed with no criterion
        anywhere, so no gap was tracked either. The row is partial because every
        polled host in the cited cases is a fixture, and Android runs no service
        suite at all, so the routes cannot be evidence there.
        """
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        monitor = rows["gui.server-monitor"]
        self.assertEqual(monitor["status"], "partial")
        self.assertEqual(monitor["area"], "GUI")
        self.assertIn("ui/src/components/monitor.ts", monitor["source"])
        self.assertIn("crates/sshboss-service/src/monitor.rs", monitor["source"])
        self.assertIn("ui-server-monitor", monitor["checks"])
        self.assertIn("service", monitor["checks"])
        for platform in ("linux", "windows"):
            self.assertIn("service", monitor["verified_on"][platform])
        self.assertNotIn("service", monitor["verified_on"]["android"],
                         "the `service` suite's own cases are the desktop hosts', "
                         "Linux-only ones included")
        self.assertIn("fixture", monitor["gap"])
        self.assertIn("real SSH server", " ".join(monitor["acceptance"]))

    def test_the_monitor_module_own_cases_are_registered_and_every_one_is_cited(self):
        """One crate, two suites: `service` maps to lib.rs and nothing else.

        The monitor's own module holds ten cases - the vendor parsers, the
        two-sample rules, the nonce that stops a polled host spoofing a builtin
        reading, the outage threshold and the probe's timeout - and until a second
        key existed for that file no row could cite any of them, so the row that
        tracks the monitor pointed at two dispatch cases in lib.rs and at the
        jsdom display instead. All three jobs run them: none carries a platform
        gate, Android's included, whose `cargo test -p sshboss-service --skip live_`
        executes them on the job's Linux host and so proves the code the APK
        carries rather than the runtime. The set is pinned complete because a
        partial citation is how a parser stops being anyone's evidence: an
        eleventh case has to be cited or deliberately left out, not overlooked.
        """
        module = (ROOT / "crates/sshboss-service/src/monitor.rs").read_text(encoding='utf-8')
        declared = re.findall(r"#\[test\]\s+fn (\w+)\(", module[module.index("#[cfg(test)]"):])
        self.assertEqual(len(declared), 10, "the module's case count changed")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        monitor = rows["gui.server-monitor"]
        self.assertEqual(sorted(monitor["checks"]["service-monitor"]), sorted(declared),
                         "every case in the module is cited, or the omission is a decision")
        for platform in ("linux", "windows", "android"):
            self.assertIn("service-monitor", monitor["verified_on"][platform])
            verification = inventory["verification"]["platforms"][platform]
            self.assertIn("service-monitor", verification["suites"],
                          "a cited suite has to be described on the platform that cites it")
            self.assertIn("service-monitor", verification["how"],
                          "the how field names the step the citation points at")
            self.assertNotIn("service-monitor", verification["not_runnable"])
        # What the cases cannot supply stays in the gap: they parse recorded text.
        self.assertIn("fixture", monitor["gap"])
        self.assertEqual(monitor["status"], "partial")

    def test_the_queue_module_own_cases_are_cited_or_deliberately_left_out(self):
        """One crate, three suites: `service` maps to lib.rs and nothing else.

        Originally the queue module held twenty-one cases under nineteen names
        - two names carry a `cfg(not(windows))` and a `cfg(windows)` arm each, so
        every host runs one arm of its own - and until `service-queue` existed no
        row could cite any of them: four rows described the decisions in prose and
        a reader could not tell that evidence from a row that has none. Fifteen of
        the nineteen are cited now, by the rows whose stated claim each one
        carries: the 'only if newer' refusals and the ASCII upload site they
        guard, the local copy's own race, cancellation, tree-name and move-source
        decisions, the staging cleanup beside the granted-folder transfers, and
        the dropped XML-log record the service reports. All three jobs run them:
        no case is gated out of a job, the two cfg pairs are a `cfg(not(windows))`
        and a `cfg(windows)` arm of one name so each host runs its own, and the
        move-source case's symlink arm is `cfg(unix)` inside an otherwise ungated
        case, so Windows runs its two other arms. Android's run is its
        `cargo test -p sshboss-service --skip live_` on the job's Linux host, so it
        proves the code the APK carries rather than the runtime.

        Four are left out on purpose and pinned here, because an uncited case is
        only honest if the omission is a decision. Two are the sync planner's own
        reports - a failed sync's partial work and baseline-save errors, and an
        excluded item's baseline and kept parent directories - and the rows that
        state those claims cite the planner's suites; moving them onto
        `sync.exclusions-delete-guard`, whose claim is that a pruned subtree
        cannot be deleted, would attribute a different decision to that row. Two
        are the queue's server-side answers - the warning a cancelled task leaves
        about partial local work, and the unfinished-work listing that includes
        queued tasks and worker cleanup - while `gui.transfer-queue-controls`
        claims the rendered controls, so citing them there would say the page was
        exercised when it was not. A twentieth name has to be cited, or added to
        this list with its reason, not overlooked.

        Three later retry-eligibility cases (24 attributes / 22 names total)
        are also deliberately omitted: they check server predicate/snapshot
        consistency, not rendered GUI controls or actual runtime acceptance.
        """
        module = (ROOT / "crates/sshboss-service/src/queue.rs").read_text(encoding='utf-8')
        lines = module.split('\n')
        declared = []
        for index, line in enumerate(lines):
            if re.match(r"\s*#\[(?:tokio::)?test\b", line):
                for following in lines[index:index + 4]:
                    match = re.search(r"\bfn\s+(\w+)\s*\(", following)
                    if match:
                        declared.append(match.group(1))
                        break
        self.assertEqual(len(declared), 24, "the module's case count changed")
        names = sorted(set(declared))
        self.assertEqual(len(names), 22, "two names carry a Windows and a non-Windows arm each")

        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        entries = list(inventory["capabilities"]) + list(inventory["sshboss_additions"])
        cited = set()
        for entry in entries:
            cited.update((entry.get("checks") or {}).get("service-queue", []))
        left_out = {
            "sync_failure_reports_partial_work_and_baseline_save_errors",
            "filter_excluded_sync_items_preserves_baseline_and_kept_parent_dirs",
            "cancellation_preserves_error_and_warns_about_partial_local_work",
            "unfinished_work_includes_queued_tasks_and_worker_cleanup",
            # Retry API/snapshot state only, not rendered queue controls or
            # runtime evidence. Do not cite the GUI row just to absorb names.
            "retry_requires_failed_or_cancelled_status_and_untouched_cleanup",
            "owned_staging_must_still_exist_and_cleanup_cannot_be_reversed",
            "queue_snapshot_reports_the_same_lifecycle_eligibility",
        }
        self.assertEqual(sorted(left_out & cited), [], "a case is cited or left out, not both")
        self.assertEqual(names, sorted(cited | left_out),
                         "every case in the module is cited, or the omission is a decision")

        for platform in ("linux", "windows", "android"):
            verification = inventory["verification"]["platforms"][platform]
            self.assertIn("service-queue", verification["suites"],
                          "a cited suite has to be described on the platform that cites it")
            self.assertIn("service-queue", verification["how"],
                          "the how field names the step the citation points at")
            self.assertNotIn("service-queue", verification["not_runnable"],
                             "these cases run in every job, so the suite is evidence and not a pointer")
        citing = [entry for entry in entries if "service-queue" in (entry.get("checks") or {})]
        self.assertEqual(len(citing), 4, "four rows rest a claim on this module")
        for entry in citing:
            key = entry.get("id") or entry.get("name")
            for platform, suites in entry["verified_on"].items():
                self.assertIn("service-queue", suites,
                              f"{key} cites the module but records no run on {platform}")

    def test_the_android_share_phases_are_cases_the_ledger_can_cite(self):
        """A phase that is only a string in a dispatch has nothing to point at.

        `platform.android-share` carried a gap saying its two emulator phases were
        inline blocks rather than named verify cases, so the ledger could not cite
        them: the checker finds an emulator case by `async function <name>(`, and an
        inline `if (phase === 'share-fail')` block has no name to cite. Both phases
        now dispatch to one, and the row cites both on Android alone, because the
        emulator smoke runs in no other job. What they prove stays narrow - one
        ACTION_SEND that `am start` delivered with a real provider URI, a manifest
        publication blocked and then retried rather than forgotten, and the same
        offer still pending with its document readable after a force-stop - and the
        gap still says a multiple-document share is never exercised, since `am
        start` builds neither the parcelable ArrayList nor ClipData.
        """
        smoke = (ROOT / "tools/android_emulator_smoke.mjs").read_text(encoding='utf-8')
        for case in ("verifyAndroidFailedShareRetained", "verifyAndroidIncomingShareIntent"):
            self.assertRegex(smoke, r"async function %s\(" % case,
                             "the checker can only cite a named function")
        self.assertIn("'share-fail') return await verifyAndroidFailedShareRetained();", smoke)
        self.assertIn("'share-intent') return await verifyAndroidIncomingShareIntent();", smoke)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        share = rows["platform.android-share"]
        self.assertEqual(share["checks"]["android-emulator"],
                         ["verifyAndroidFailedShareRetained", "verifyAndroidIncomingShareIntent"])
        self.assertIn("android-emulator", share["verified_on"]["android"])
        for platform in ("linux", "windows"):
            self.assertNotIn("android-emulator", share["verified_on"][platform],
                             "the emulator smoke runs only in the Android job")
        self.assertNotIn("inline blocks rather than named verify cases", share["gap"])
        self.assertIn("ACTION_SEND_MULTIPLE", share["gap"])
        self.assertIn("ACTION_SEND_MULTIPLE", share["acceptance"][0],
                      "what remains is the multiple-document share, not the naming")
        self.assertNotIn("named verify cases", share["acceptance"][0])

    def test_the_interrupted_restore_recovery_the_emulator_runs_is_cited(self):
        """The row said interrupted recovery was unverified while a job ran it.

        `backup.full-export-import`'s gap listed "recovery from a valid interrupted
        transaction" beside cross-device portability as unverified, but the smoke
        force-stops the application mid-import and restarts it into a pending
        journal, and the phase that meets it asserts configuration gated, a wrong
        password refused and the original site set restored. It asserted that as an
        inline block, so no row could name it. Run 46373659761 is a green Android
        job whose watcher, fixture and restore journal are byte-identical to
        fe75acd's and whose only harness difference is a log annotation, and its
        step interrupts both restores twice - so the full transaction's recovery has
        been observed, just not in a run of the current workflow, and the gap now
        says which of the two that is instead of claiming neither happened.
        """
        smoke = (ROOT / "tools/android_emulator_smoke.mjs").read_text(encoding='utf-8')
        self.assertRegex(smoke, r"async function verifyAndroidInterruptedImportRecovered\(")
        self.assertIn("'interruption-recover') return await verifyAndroidInterruptedImportRecovered();", smoke)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        backup = rows["backup.full-export-import"]
        self.assertIn("verifyAndroidInterruptedImportRecovered", backup["checks"]["android-emulator"])
        self.assertIn("android-emulator", backup["verified_on"]["android"])
        self.assertNotIn("recovery from a valid interrupted transaction", backup["gap"])
        self.assertIn("46373659761", backup["gap"],
                      "the run the full transaction's recovery rests on is named")
        self.assertIn("green run of the Android job", backup["acceptance"][1])
        description = inventory["verification"]["platforms"]["android"]["suites"]["android-emulator"]
        self.assertIn("mid-restore", description,
                      "the suite description has to say the smoke interrupts restores")

    def test_an_emulator_phase_no_row_can_cite_is_declared_a_fixture(self):
        """The inline-phase blind spot is pinned shut rather than fixed one at a time.

        Two phases were uncitable for no reason but their shape: a block under
        `if (phase === 'share-fail')` has no name for the checker's `async function`
        pattern to find, so a real SEND intent, a blocked manifest retry and an
        interrupted-restore recovery all ran in every Android job and evidenced
        nothing. Naming them is the fix, but nothing then stops the next phase being
        added inline, so the phases that stay inline are listed here with the reason
        each is not a case: a fixture that stages state, or a phase whose own throw
        is the point because the harness kills the process around it.
        """
        text = (ROOT / "tools/android_emulator_smoke.mjs").read_text(encoding='utf-8')
        declared = re.search(r"assert\.ok\(\[(.*?)\]\.includes\(phase\)", text, re.S).group(1)
        phases = re.findall(r"'([a-z0-9-]+)'", declared)
        self.assertGreater(len(phases), 20, "the phase list changed shape")
        fixtures = {
            "initial": "the fall-through path: capability registration and the navigation guard",
            "backup-setup": "a fixture: it creates the vault and site later phases interrupt",
            "interruption-export": "a fixture: it stages the two bundles the import phases restore",
            "interruption-import": "its own throw is the point: the harness force-stops it mid-import",
            "full-interruption-import": "its own throw is the point: the harness force-stops it mid-import",
        }
        dispatch = "\n".join(line for line in text.splitlines() if "return await verify" in line)
        for phase in phases:
            if phase in fixtures:
                self.assertNotIn("'%s'" % phase, dispatch,
                                 "%s is declared a fixture but is dispatched to a case" % phase)
                continue
            if phase.startswith("bio-"):
                self.assertIn(".startsWith('bio-')", dispatch)
                continue
            self.assertIn("'%s'" % phase, dispatch,
                          "phase %s is an inline block, so no row can cite it" % phase)

    def test_the_rows_chunk_9_left_open_name_the_surface_they_ran_on(self):
        """Chunk 9's Done-when is a sentence each row has to be able to answer.

        "Each row names what ran, on which desktop or compositor, and what
        remains device-only" is prose, so it is easy to lose: these five rows
        cited evidence without ever saying whether a window manager, a
        compositor or a desktop session was involved. The fragments below are
        the answers, pinned so a later edit cannot quietly drop them.
        """
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        surfaces = {
            "desktop.wayland-session": ("Chunk 9 names the two Linux surfaces",
                                        "headless-backend.so", "openbox", "device-only"),
            "desktop.scheme-handlers": ("xvfb-run -a", "openbox",
                                        "_NET_SUPPORTED", "device-only"),
            "gui.native-path-drop": ("Chunk 9 added no drop on any desktop surface",
                                     "/proc/<pid>/exe", "device-only"),
            "platform.terminal-and-console": ("None of this ran inside a desktop session",
                                              "synthetic frames", "device-only"),
            "platform.linux-file-events": ("What ran, and where:", "inotify",
                                           "watch budget", "device-only"),
            "platform.posix-runtime-services": ("as a pointer, not as evidence",
                                                "no compositor involved", "device-only"),
        }
        for row_id, fragments in surfaces.items():
            notes = rows[row_id]["notes"]
            for fragment in fragments:
                self.assertIn(fragment, notes, row_id + " no longer says " + fragment)

    def test_the_real_ledger_is_consistent(self):
        """The shipped inventory has to satisfy its own rules, and the evidence
        it claims has to be evidence the platform it ships on produces."""
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        errors = []
        capabilities = check_capabilities(inventory, errors)
        entries = (list(inventory["commands"].values()) + inventory["features"] +
                   inventory.get("sshboss_additions", []) + capabilities)
        check_verification(inventory, entries, errors)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(len(capabilities), 80)
        self.assertEqual((ROOT / "docs/linux-feature-inventory.md").read_text(encoding='utf-8'),
                         matrix_report(inventory))
        # SSHBoss ships on Linux, Windows, and Android via Rust+Tauri: the
        # ledger names exactly those platforms, so no entry can cite evidence
        # from a host this client is not built for.
        platforms = inventory["verification"]["platforms"]
        self.assertEqual(sorted(platforms), ["android", "linux", "windows"])
        cited = [e for e in entries if e.get("verified_on")]
        self.assertTrue(cited, "no entry records any evidence at all")
        for entry in cited:
            self.assertTrue(set(entry["verified_on"]).issubset(set(platforms)),
                             str(entry.get("name")) + ": cites a platform the "
                             "ledger does not ship on")
        # Promotion is allowed only when every aspect of the claim is
        # accounted for: the platform the ledger ships on contributes at
        # least one suite that actually ran the behaviours the notes
        # describe, the notes say which suites those are, and no aspect
        # of the entry is still listed as missing inside the claim.
        verified = [e for e in entries if e["status"] == "verified"]
        for entry in verified:
            label = entry.get("name") or entry.get("id") or "?"
            cited = entry.get("verified_on")
            self.assertTrue(cited, label + ": verified with no evidence at all")
            self.assertEqual(sorted(cited), sorted(platforms),
                             label + ": a platform the ledger ships on has "
                             "no evidence for this entry")
            for platform, suites in cited.items():
                self.assertTrue(suites,
                                label + ": " + platform + " cites no suite")
            if entry in capabilities:
                # Unlike the broad ledger, these rows cite the exact cases;
                # a suite name alone is no longer enough for 'verified'.
                self.assertTrue(entry["checks"], label + ": no test cases")
                self.assertNotIn("gap", entry, label + ": still has a gap")
            else:
                self.assertRegex(
                    entry["notes"], r"(?i)covered by|covered on",
                    label + ": the notes never say which evidence covers which "
                    "behaviour")
                self.assertNotIn(
                    "Missing:", entry["notes"],
                    label + ": a verified claim still lists a missing aspect")


class SuiteRegistryTest(unittest.TestCase):
    """A suite key is a promise that a file can be run.

    Two keys used to name `automation/test_psmodule.py` and
    `automation/test_dotnet.py`; neither has ever been in this tree, and no row
    cited them, so nothing failed and the registry quietly implied the wrappers
    had a harness. A key without a file is now an error.
    """

    def test_every_suite_key_names_a_file_in_the_tree(self):
        for suite, relative in sorted(checker.CASE_SOURCES.items()):
            self.assertTrue((ROOT / relative).is_file(),
                            suite + " points at " + relative + ", which is not in the tree")


if __name__ == "__main__":
    unittest.main()
