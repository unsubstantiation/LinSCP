"""The automation channel's named actions have to match the routes it serves.

`docs/automation-channel.md` carries a table of action names, methods and routes so
a script can be written against something a person can read. Nothing enforces a
markdown table, so a route that is renamed or withdrawn would leave the document
describing an API that no longer exists - and the last two audits both found rows
that described a tree which had moved on. This makes the table a check: every row
must name a route the service's own dispatch still matches.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCUMENT = ROOT / "docs/automation-channel.md"
SERVICE = ROOT / "crates/sshboss-service/src/lib.rs"
VOCABULARY = ROOT / "crates/sshboss-service/src/automation_script.rs"
ACTION = re.compile(r'Action::new\("(?P<action>[a-z0-9-]+)", "(?P<method>GET|POST)", "(?P<path>/api/[a-z0-9/.-]+)"\)')

ROW = re.compile(r"^\| `(?P<action>[a-z0-9-]+)` \| `(?P<method>GET|POST)` \| `(?P<path>/api/[a-z0-9/.-]+)` \| (?P<what>.+) \|$")


def parse_table(text):
    """The table's rows, from the document section that holds them."""
    rows = []
    for line in text.splitlines():
        match = ROW.match(line)
        if match:
            rows.append(match.groupdict())
    return rows


def verify(rows, service_text):
    """Every named action has to be a route the service still dispatches.

    The service matches on `(method, path)` pairs, so that is what is compared:
    an action whose route exists under a different method is as broken as one
    whose route is gone.
    """
    errors = []
    if not rows:
        errors.append("the named-action table is empty or its rows no longer parse")
    names = [row["action"] for row in rows]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        errors.append("an action name is listed twice: " + ", ".join(duplicates))
    for row in rows:
        arm = f'("{row["method"]}", "{row["path"]}")'
        if arm not in service_text:
            errors.append(f'{row["action"]} names {row["method"]} {row["path"]}, which the service does not dispatch')
        if not row["what"].strip():
            errors.append(f'{row["action"]} has no description')
    for required in ("status", "open-tab", "close-tab"):
        if required not in names:
            errors.append(f"the table no longer names {required}, which a script needs first")
    return errors


def parse_vocabulary(path):
    """The actions the runtime resolves, read from the source that resolves them."""
    text = path.read_text(encoding="utf-8")
    start = text.index("pub const ACTIONS")
    end = text.index("];", start)
    return [match.groupdict() for match in ACTION.finditer(text[start:end])]


class AutomationVocabularyTest(unittest.TestCase):
    """The document and the resolver have to be the same list.

    The table was a table and nothing more: a name in it resolved to nothing at
    run time. Now `automation_script::ACTIONS` is what a script is checked
    against, so the two can disagree - a name documented but not resolvable, or
    resolvable but undocumented - and either way a reader is told something the
    runtime does not do.
    """

    def test_the_document_and_the_resolver_name_the_same_actions(self):
        documented = {row["action"]: (row["method"], row["path"])
                      for row in parse_table(DOCUMENT.read_text(encoding="utf-8"))}
        resolved = {row["action"]: (row["method"], row["path"])
                    for row in parse_vocabulary(VOCABULARY)}
        self.assertEqual(sorted(documented), sorted(resolved),
                         "the documented actions and the script vocabulary are different lists")
        for name in documented:
            self.assertEqual(documented[name], resolved[name],
                             f"{name} is documented as {documented[name]} and resolved as {resolved[name]}")

    def test_every_resolved_action_is_a_route_the_service_dispatches(self):
        service = SERVICE.read_text(encoding="utf-8")
        for row in parse_vocabulary(VOCABULARY):
            self.assertIn(f'("{row["method"]}", "{row["path"]}")', service,
                          f'{row["action"]} resolves to a route the service does not dispatch')

    def test_the_runner_route_exists_and_runs_the_vocabulary(self):
        service = SERVICE.read_text(encoding="utf-8")
        self.assertIn('("POST", "/api/automation/run")', service,
                      "the vocabulary has no route that runs a script")
        self.assertIn("automation_script::parse_line", service,
                      "the runner must parse through the vocabulary, not its own copy")
        self.assertIn("automation_script::MAX_SCRIPT_LINES", service,
                      "the runner must bound how many lines one request runs")


class AutomationActionTableTest(unittest.TestCase):
    def test_every_named_action_is_a_route_the_service_serves(self):
        rows = parse_table(DOCUMENT.read_text(encoding="utf-8"))
        self.assertEqual(verify(rows, SERVICE.read_text(encoding="utf-8")), [])

    def test_a_route_that_was_withdrawn_fails_the_check(self):
        # The tree this document is checked against, minus one arm: the row for a
        # withdrawn route must fail rather than quietly stay documented.
        service = SERVICE.read_text(encoding="utf-8")
        withdrawn = service.replace('("POST", "/api/tabs/close") =>', '("POST", "/api/tabs/close-v2") =>', 1)
        self.assertNotEqual(withdrawn, service, "the arm this case removes is no longer in the service")
        rows = parse_table(DOCUMENT.read_text(encoding="utf-8"))
        errors = verify(rows, withdrawn)
        self.assertTrue(any("close-tab names POST /api/tabs/close" in error for error in errors), errors)

    def test_a_table_that_stopped_parsing_is_a_failure_not_an_empty_pass(self):
        # A markdown reformat that changed the pipes would otherwise leave the
        # check with nothing to compare and nothing to say.
        self.assertEqual(parse_table("| Action | Method | Route |\n| --- | --- | --- |\n"), [])
        self.assertTrue(verify([], "irrelevant"))

    def test_a_duplicate_or_descriptionless_row_is_refused(self):
        service = SERVICE.read_text(encoding="utf-8")
        rows = [
            {"action": "status", "method": "GET", "path": "/api/status", "what": "the health answer"},
            {"action": "status", "method": "GET", "path": "/api/status", "what": " "},
            {"action": "open-tab", "method": "POST", "path": "/api/tabs/open", "what": "Open"},
            {"action": "close-tab", "method": "POST", "path": "/api/tabs/close", "what": "Close"},
        ]
        errors = verify(rows, service)
        self.assertTrue(any("listed twice" in error for error in errors), errors)
        self.assertTrue(any("no description" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
