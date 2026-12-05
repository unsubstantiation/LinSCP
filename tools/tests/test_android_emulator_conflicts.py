"""Keep the emulator smoke on the contract the service actually implements.

Run 47524417661 failed this harness inside `verifyAndroidGrantedSafTransfers`
with "Existing SAF destination was not protected". The service had stopped
refusing that download with 409: since the pending-decision work it retains the
prepared job as one operation and publishes nothing until a decision arrives, so
the harness's `error.status === 409` could never be true again. The property the
case exists to prove - the existing provider document survives - was intact; the
assertion was reading an answer the service no longer gives.

The retry made it worse rather than better. `adb install -r` keeps app data, so
the second attempt began with the SAF grant the first attempt had taken out, and
the first phase's "nothing is granted yet" precondition was false for a reason
that had nothing to do with the build. The driver now uninstalls first.

Nothing here runs an emulator; these cases keep the assertions pointed at the
routes and payload fields the service serves.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
HARNESS = ROOT / "tools" / "android_emulator_smoke.mjs"
DRIVER = ROOT / "tools" / "android_emulator_smoke.sh"
CI = ROOT / "tools" / "android_emulator_ci.py"
SERVICE = ROOT / "crates" / "sshboss-service" / "src" / "lib.rs"


class AndroidEmulatorConflictTests(unittest.TestCase):
    def setUp(self):
        self.harness = HARNESS.read_text(encoding="utf-8")
        self.service = SERVICE.read_text(encoding="utf-8")

    def test_an_existing_granted_destination_is_a_pending_decision(self):
        start = self.harness.index("async function verifyAndroidGrantedSafTransfers")
        # The next case at the same two-space indentation bounds this one.
        end = self.harness.index("\n  async function ", start)
        body = self.harness[start:end]
        self.assertIn("pending_conflict_operation", body,
                      "an existing SAF destination must be asserted as a retained conflict")
        self.assertIn("pending.conflicts", body,
                      "the retained operation must name the conflicted destination")
        self.assertNotIn("conflict = error.status === 409", body,
                         "the service retains that conflict instead of refusing it")
        # Nothing may reach the provider before the decision.
        self.assertIn("Pending SAF conflict published provider bytes", body)
        self.assertIn("Existing SAF destination was not protected", body,
                      "the property the case protects must still be asserted")

    def test_the_decision_it_sends_is_one_the_service_accepts(self):
        self.assertIn("'POST', '/api/transfer/conflict-decision'", self.harness)
        self.assertIn('operation_id: pending.pending_conflict_operation', self.harness,
                      "the decision must name the operation the service returned")
        self.assertIn("decision: 'cancel'", self.harness)
        # The route, the id field and the decision vocabulary are the service's.
        self.assertIn('("POST", "/api/transfer/conflict-decision")', self.service)
        self.assertIn('body.get("operation_id")', self.service)
        self.assertRegex(self.service, r'"overwrite" \| "skip" \| "rename" \| "cancel"')
        # A cancelled operation releases its staged work and enqueues nothing.
        self.assertIn('if decision == "cancel"', self.service)

    def test_a_destination_that_exists_is_answered_202_not_409(self):
        # Pinned at the service, so a future change to the status is caught here
        # rather than on an emulator twelve minutes into a run.
        self.assertIn('"pending_conflict_operation": op_id', self.service)
        self.assertRegex(self.service, r"ApiReply \{ status: 202, payload: json!\(\{\"success\": true, \"pending_conflict_operation\"")

    def test_each_attempt_starts_without_the_previous_grant(self):
        driver = DRIVER.read_text(encoding="utf-8")
        install = driver.index("adb install -r android-artifacts/sshboss-android-debug.apk")
        uninstall = driver.rindex("adb uninstall \"$application\"", 0, install)
        self.assertLess(uninstall, install,
                        "the package must be removed before it is installed, or a "
                        "retry inherits the grants and data the last attempt left")
        self.assertIn(">/dev/null 2>&1 || true", driver[uninstall:install])

    def test_the_retry_still_resets_the_app_between_the_two_passes(self):
        ci = CI.read_text(encoding="utf-8")
        self.assertIn("'pm', 'clear'", ci,
                      "the full and backup-only passes need a fresh vault between them")
        self.assertIn("for attempt in (1, 2)", ci)
        # The uninstall is what makes the retry safe, so the two must stay together.
        self.assertTrue(re.search(r"adb uninstall", DRIVER.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
