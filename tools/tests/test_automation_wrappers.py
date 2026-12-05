"""The two automation clients are only worth their source if something runs them.

`automation/LinSCP.Automation.psm1` and `automation/LinscpAutomationClient.cs`
had no harness at all: no file cited them, no workflow built them, and the suite
keys that once promised one pointed at files that never existed. The Windows
workflow now launches the packaged window and speaks to it through both.

These cases hold that wiring in place and keep the clients' guards where the
ledger says they are. They do not run the clients - that needs `pwsh`, `dotnet`
and a Windows desktop - so they prove the harness is connected, not that it
passes.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "windows-build.yml"
SMOKE = ROOT / "tools" / "windows_automation_smoke.ps1"
MODULE = ROOT / "automation" / "LinSCP.Automation.psm1"
CLIENT = ROOT / "automation" / "LinscpAutomationClient.cs"


class AutomationWrapperHarnessTest(unittest.TestCase):
    def test_the_windows_workflow_launches_the_window_and_both_clients(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("windows_automation_smoke.ps1", workflow,
                      "the Windows workflow no longer runs the automation clients")
        self.assertIn("target/release/linscp-gui.exe", workflow,
                      "the step no longer names the packaged window it talks to")

        smoke = SMOKE.read_text(encoding="utf-8")
        self.assertIn("automation/LinSCP.Automation.psm1", smoke,
                      "the harness no longer loads the shipped PowerShell module")
        self.assertIn("automation/LinscpAutomationClient.cs", smoke,
                      "the harness no longer compiles the shipped .NET client")
        self.assertRegex(smoke, r"param\(\s*\n\s*\[Parameter\(Mandatory = \$true\)\]",
                         "the harness must be told which binary to launch")
        self.assertIn(".instance-ipc", smoke,
                      "the harness must wait for the published endpoint, not guess a port")
        # A read proves the channel exists; a write proves the envelope carries a
        # body and that the other client can see what it did.
        self.assertIn("'/api/vault/unlock'", smoke,
                      "the harness no longer exercises a state-changing route")
        # The .NET program inside the harness is C#, so its path carries double
        # quotes; assert the route, not the quoting.
        self.assertIn("api/vault/status", smoke,
                      "the .NET client no longer reads the state the module produced")

    def test_the_harness_stays_inside_the_api(self):
        smoke = SMOKE.read_text(encoding="utf-8")
        self.assertIn("'/api/status'", smoke,
                      "the harness no longer exercises a real API route")
        # The refusal is part of the evidence: a client that accepts any path is
        # not the client the ledger describes.
        self.assertIn("'/etc/passwd'", smoke,
                      "the harness no longer asserts that a non-API path is refused")
        self.assertIn("refused", smoke,
                      "the non-API assertion must be asserted, not merely attempted")

    def test_the_clients_keep_the_guards_the_ledger_claims(self):
        module = MODULE.read_text(encoding="utf-8")
        self.assertIn("$Path.StartsWith('/api/')", module,
                      "the PowerShell module no longer refuses non-API paths")
        self.assertRegex(module, r"ValidateSet\('GET', 'POST'\)",
                         "the PowerShell module no longer limits the method")
        self.assertIn("127.0.0.1", module,
                      "the PowerShell module no longer checks for a loopback address")

        client = CLIENT.read_text(encoding="utf-8")
        self.assertIn("MaxEnvelopeBytes = 1 << 20", client,
                      "the .NET client no longer mirrors the 1 MiB envelope cap")
        self.assertIn('methodUpper != "GET" && methodUpper != "POST"', client,
                      "the .NET client no longer limits the method")
        self.assertIn('"::1"', client,
                      "the .NET client no longer checks for a loopback address")

    def test_the_harness_is_not_hidden_behind_a_pull_request(self):
        # No workflow may run on a pull request until that policy changes on
        # purpose: the change is pinned separately in test_workflow_triggers.py.
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("pull_request", workflow,
                         "the automation harness must not be what smuggles a "
                         "pull_request trigger into the Windows workflow")


if __name__ == "__main__":
    unittest.main()
