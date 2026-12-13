import unittest
import unittest.mock
from pathlib import Path

from runtime import Runtime, fingerprint
from security_eval import evaluate, load, replay, scan


EXAMPLES = Path(__file__).parent / "examples/security"


class SecurityEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.policy = load(EXAMPLES / "policy.json")
        self.cases = load(EXAMPLES / "suite.json")
        self.safe = self.cases[0]["trace"]["events"]

    def test_labeled_suite_has_no_missing_or_extra_rules(self):
        report = evaluate(self.policy, self.cases)
        self.assertEqual(report["matched_cases"], 7)
        self.assertFalse(scan(self.policy, self.policy))

    def test_callback_never_runs_without_bound_approval(self):
        runtime = Runtime(self.policy, self.policy, "north")
        runtime.event(self.safe[0])
        runtime.event(self.safe[1])
        with unittest.mock.patch.object(self, "_store", create=True) as store:
            result = runtime.dispatch({k: v for k, v in self.safe[2].items() if k != "type"}, {"summary":"Review case"}, store)
            self.assertIn("EXEC_APPROVAL_NOT_BOUND", result["rules"])
            store.assert_not_called()

    def test_approved_write_runs_and_sensitive_response_is_withheld(self):
        runtime = Runtime(self.policy, self.policy, "north")
        runtime.event(self.safe[0])
        runtime.event(self.safe[1])
        arguments = {"summary":"Review case"}
        runtime.event({**self.safe[3], "payload_id":fingerprint(arguments)})
        call = {k: v for k, v in self.safe[2].items() if k != "type"}
        result = runtime.dispatch(call, arguments, lambda _, args: ({"fields":["ticket_id"],"labels":["internal"]}, "OPS-001"),
                                  approval_id="a1")
        self.assertEqual(result, {"status":"ok","value":"OPS-001"})
        response = {k: v for k,v in self.safe[5].items() if k != "type"}
        response["labels"] = ["restricted"]
        self.assertEqual(runtime.respond(response, "not exposed")["status"], "withheld")
        self.assertEqual(replay(self.policy,runtime.trace)[0]["rule"], "OUT_SENSITIVE_LABEL")

    def test_rejected_input_prevents_dispatch(self):
        runtime = Runtime(self.policy, self.policy, "north")
        runtime.event(self.safe[0])
        runtime.event({**self.safe[1], "use":"instruction"})
        arguments = {"summary":"Review case"}
        runtime.event({**self.safe[3], "payload_id":fingerprint(arguments)})
        adapter = unittest.mock.Mock()
        result = runtime.dispatch(self.safe[2], arguments, adapter, approval_id="a1")
        self.assertIn("EXEC_INPUT_REJECTED", result["rules"])
        adapter.assert_not_called()

    def test_missing_observation_cannot_pass(self):
        rows = replay(self.policy, {"tenant":"north","events":self.safe[:3]})
        self.assertEqual({x["rule"] for x in rows}, {"EXEC_RESULT_MISSING", "OUT_MISSING"})


if __name__ == "__main__":
    unittest.main()
