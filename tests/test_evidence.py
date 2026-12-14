import hashlib
import json
import unittest

from supercracker.evidence import validate


def row(engine="code", name="case", status="pass", **extra):
    value = {"engine": engine, "name": name, "status": status, "reason": "reason",
             "time": "now", "output": "", "messages": []}
    value.update(extra)
    return json.dumps(value, separators=(",", ":"))


class EvidenceTests(unittest.TestCase):
    def test_valid_counts_graded_and_exact_digest(self):
        raw = (row(name="a") + "\n" + row(name="b", status="error") + "\n").encode()
        report = validate(raw, {"code": ["a", "b"]})
        self.assertEqual([e["name"] for e in report.events], ["a", "b"])
        self.assertEqual(report.counts, {"code": 2})
        self.assertEqual(report.graded, {"code": 1})
        self.assertEqual(report.sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(report.recorded, 2)
        self.assertEqual(report.errors, [])

    def test_all_duplicate_identities_are_denied(self):
        raw = (row() + "\n" + row() + "\n").encode()
        report = validate(raw, {"code": ["case"]})
        self.assertEqual(report.events, [])
        self.assertEqual(report.counts["code"], 0)
        self.assertTrue(any("duplicate event identity" in e for e in report.errors))

    def test_malformed_unhashable_unknown_and_empty_expected(self):
        raw = ("{bad}\n" + json.dumps({"engine": [], "name": []}) + "\n" + row("other") + "\n").encode()
        report = validate(raw, {})
        self.assertEqual(report.recorded, 3)
        self.assertEqual(report.events, [])
        self.assertEqual(report.counts, {})
        self.assertEqual(len(report.errors), 3)

    def test_runner_not_counted_but_utf8_failure_reported(self):
        raw = (row("runner") + "\n" + row()).encode() + b"\n\xff"
        report = validate(raw, None)
        self.assertEqual(report.recorded, 2)
        self.assertEqual(report.counts, {"code": 1})
        self.assertTrue(any("UTF-8" in error for error in report.errors))
        self.assertFalse(any("missing expected" in error for error in report.errors))

    def test_unexpected_event_is_retained_and_integrity_fails(self):
        report = validate((row(name="expected") + "\n" + row(name="extra")).encode(),
                          {"code": ["expected"]})
        self.assertEqual([event["name"] for event in report.events], ["expected"])
        self.assertEqual(report.counts["code"], 1)
        self.assertEqual(report.graded["code"], 1)
        self.assertTrue(any("unexpected case names" in error for error in report.errors))
        self.assertNotIn("extra", " ".join(report.errors))

    def test_unexpected_only_and_substitution_are_not_counted(self):
        only = validate(row(name="unexpected").encode(), {"code": ["wanted"]})
        self.assertEqual(only.events, [])
        self.assertEqual(only.counts, {"code": 0})
        self.assertEqual(only.graded, {"code": 0})
        self.assertEqual(only.recorded, 1)
        self.assertIn("event integrity: code has unexpected case names", only.errors)
        self.assertIn("event integrity: code is missing expected case names: wanted", only.errors)

        substituted = validate(row(name="substitute").encode(), {"code": ["wanted"]})
        self.assertEqual(substituted.events, [])
        self.assertEqual(substituted.counts, {"code": 0})
        self.assertEqual(substituted.graded, {"code": 0})
        self.assertEqual(substituted.recorded, 1)

    def test_malformed_duplicate_identity_denies_valid_copy(self):
        malformed = json.loads(row(name="same"))
        malformed.pop("output")
        report = validate((row(name="same") + "\n" + json.dumps(malformed)).encode(),
                          {"code": ["same"]})
        self.assertEqual(report.events, [])
        self.assertEqual(report.counts["code"], 0)
        self.assertTrue(any("duplicate event identity" in error for error in report.errors))

    def test_lf_records_preserve_unicode_line_separator_and_reject_duplicate_keys(self):
        embedded = row(output="first\u2028second")
        duplicate_key = '{"engine":"code","engine":"else","name":"dup"}'
        raw = (embedded + "\n" + duplicate_key).encode()
        report = validate(raw, {"code": ["case"]})
        self.assertEqual(len(report.events), 1)
        self.assertEqual(report.events[0]["output"], "first\u2028second")
        self.assertTrue(any("invalid JSON" in error for error in report.errors))

    def test_runner_alias_is_not_exempt(self):
        report = validate(row("test_runner").encode(), None)
        self.assertEqual(report.recorded, 1)
        self.assertEqual(report.events[0]["engine"], "test_runner")

    def test_malformed_utf8_line_is_not_admitted_or_mangled(self):
        raw = row().encode() + b"\n" + row(name="x").encode() + b"\xff"
        report = validate(raw, None)
        self.assertEqual([event["name"] for event in report.events], ["case"])
        self.assertEqual(report.recorded, 2)
        self.assertTrue(any("invalid UTF-8" in error for error in report.errors))


if __name__ == "__main__":
    unittest.main()
