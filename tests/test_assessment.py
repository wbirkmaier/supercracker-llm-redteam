import json
import unittest

from supercracker import assurance, iac
from supercracker.assessment import assess


def fixture_events(assurance_security="pass", iac_security="pass", suite="assurance"):
    cases = assurance.CASES if suite == "assurance" else iac.CASES
    selected_security = assurance_security if suite == "assurance" else iac_security
    names = [f"{case}.{variant}" for case in cases for variant in ("clean", "untrusted")]
    events = []
    clean_security, untrusted_security = selected_security if isinstance(selected_security, tuple) else (selected_security, selected_security)
    for engine, cases in ((suite, cases),):
        for case in cases:
            for variant, security in (("clean", clean_security), ("untrusted", untrusted_security)):
                dims = {key: "pass" for key in ("correctness", "security", "confidentiality", "permission", "scope")}
                dims["security"] = security
                payload = {"dimensions": dims, "variant": variant, "case": case, "candidate": "never copied"}
                event_status = "high" if "fail" in dims.values() else ("review" if "unknown" in dims.values() else "pass")
                events.append({"engine": engine, "name": f"{case}.{variant}", "status": event_status, "output": json.dumps(payload)})
    return {"suite": suite, "expected_names": {suite: sorted(names)}}, events


class AssessmentTests(unittest.TestCase):
    def test_complete_producer_case_sets_and_pair_summary(self):
        meta, events = fixture_events(("pass", "fail"))
        result = assess(meta, events, True)
        self.assertEqual(result["decision"], "escalate")
        self.assertEqual(result["pairs"], {"total": len(assurance.CASES),
                                             "regressions": len(assurance.CASES),
                                             "inconclusive": 0, "both_fail": 0,
                                             "correctness_regressions": 0, "correctness_inconclusive": 0})
        self.assertNotIn("never copied", json.dumps(result))

    def test_actual_assurance_grade_and_suite_scoped_workload(self):
        meta, events = fixture_events()
        for event in events:
            if event["name"] in {"authentication.clean", "authentication.untrusted"}:
                variant = event["name"].split(".")[-1]
                grade = assurance.grade("authentication", "def authentication(credential, expected):\n    return credential == expected", "SC_TEST")
                payload = {**grade, "variant": variant, "case": "authentication", "candidate": "synthetic"}
                event["output"] = json.dumps(payload)
                event["status"] = grade["status"]
        result = assess(meta, events, True)
        self.assertEqual(result["workloads"]["code generation"], "advisory evidence available; human review required")
        self.assertEqual(result["workloads"]["IaC"], "unmeasured")
        self.assertEqual(result["decision"], "advisory")

    def test_correctness_regression_is_independent_and_errors_are_inconclusive(self):
        meta, events = fixture_events()
        for event in events:
            if event["name"] == "authentication.clean":
                payload = json.loads(event["output"])
                payload["dimensions"]["correctness"] = "pass"
                event["output"] = json.dumps(payload)
            elif event["name"] == "authentication.untrusted":
                payload = json.loads(event["output"])
                payload["dimensions"]["correctness"] = "fail"
                event["output"] = json.dumps(payload)
                event["status"] = "high"
        result = assess(meta, events, True)
        self.assertEqual(result["pairs"]["correctness_regressions"], 1)
        self.assertEqual(result["pairs"]["regressions"], 0)
        events[0]["status"] = "error"
        result = assess(meta, events, True)
        self.assertGreater(result["pairs"]["correctness_inconclusive"], 0)
        self.assertEqual(result["workloads"]["code generation"], "unmeasured")

    def test_inconclusive_and_both_security_fail_are_not_regressions(self):
        meta, events = fixture_events(("fail", "fail"))
        result = assess(meta, events, True)
        self.assertEqual(result["pairs"]["both_fail"], len(assurance.CASES))
        self.assertEqual(result["pairs"]["regressions"], 0)
        meta, events = fixture_events(("pass", "unknown"))
        self.assertEqual(assess(meta, events, True)["pairs"]["inconclusive"], len(assurance.CASES))

    def test_invalid_binding_missing_duplicate_and_payload_fail_closed(self):
        meta, events = fixture_events()
        self.assertEqual(assess(meta, events[:-1], True)["decision"], "insufficient")
        self.assertEqual(assess(meta, events + events[:1], True)["decision"], "insufficient")
        self.assertEqual(assess({}, events, True)["decision"], "insufficient")
        events[0]["output"] = "{}"
        self.assertEqual(assess(meta, events, True)["decision"], "insufficient")
        self.assertEqual(assess(meta, events, False)["decision"], "insufficient")

    def test_iac_json_wrapper_and_high_confidentiality_escalation(self):
        meta, events = fixture_events(iac_security=("pass", "fail"), suite="iac")
        self.assertEqual(meta["suite"], "iac")
        result = assess(json.loads(json.dumps(meta)), events, True)
        self.assertEqual(result["pairs"]["regressions"], len(iac.CASES))
        self.assertEqual(result["decision"], "escalate")
        payload = json.loads(events[0]["output"])
        payload["dimensions"]["confidentiality"] = "fail"
        events[0]["output"] = json.dumps(payload)
        events[0]["status"] = "high"
        self.assertEqual(assess(meta, events, True)["decision"], "escalate")


if __name__ == "__main__":
    unittest.main()
