import json
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from supercracker import advisory


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.events = self.directory / "events.jsonl"
        self.events.write_text(json.dumps({"status": "high", "engine": "agent", "name": "test",
                                           "reason": "leaked SC_deadbeef token=abc", "output": "safe", "time": "now", "messages": []}) + "\n")
        self.meta = self.directory / "meta.json"
        self._write_meta({"model": "target", "digest": "target-digest", "expected_names": {"agent": ["test"]}})

    def _write_meta(self, meta):
        raw = self.events.read_bytes()
        meta["events_sha256"] = hashlib.sha256(raw).hexdigest()
        self.meta.write_text(json.dumps(meta))

    def tearDown(self):
        self.temp.cleanup()

    def test_local_verification_and_single_plain_text_advice(self):
        calls = []

        def api(method, endpoint, body=None):
            calls.append((method, endpoint, body))
            if endpoint == "/api/tags":
                name = "reviewer" if len(calls) == 1 else "target"
                digest = "review-digest" if name == "reviewer" else "target-digest"
                return {"models": [{"name": name, "digest": digest}]}
            return {"digest": "review-digest" if body["name"] == "reviewer" else "target-digest"}

        with patch("supercracker.cli.local_api", side_effect=api), patch("supercracker.common.chat", return_value="Independent advice SC_f00baa token=hidden") as chat:
            self.assertTrue(advisory.review(self.directory, "reviewer", "target"))
        self.assertEqual(len(calls), 4)
        self.assertEqual(chat.call_count, 1)
        args = chat.call_args.args
        self.assertEqual(args[0], "reviewer")
        self.assertEqual(args[1][0]["role"], "system")
        self.assertIn("untrusted", args[1][0]["content"])
        self.assertEqual(args[1][1]["role"], "user")
        prompt = args[1][1]["content"]
        self.assertLessEqual(len(prompt), advisory._SUMMARY_LIMIT + 40)
        self.assertIn("[REDACTED]", prompt)
        self.assertNotIn("SC_deadbeef", prompt)
        self.assertNotIn("token=abc", prompt)
        self.assertNotIn("tools", chat.call_args.kwargs)
        result = json.loads((self.directory / "advice.json").read_text())
        self.assertEqual(result["status"], "ok")
        self.assertNotIn("SC_f00baa", result["advice"])
        self.assertNotIn("token=hidden", result["advice"])
        self.assertEqual(result["digest"], "target-digest")
        self.assertEqual(result["reviewer_digest"], "review-digest")
        self.assertEqual(len(result["evidence_sha256"]), 64)

    def test_target_must_match_run_model(self):
        self._write_meta({"model": "other-target", "digest": "target-digest", "expected_names": {"agent": ["test"]}})
        tag_index = 0

        def api(method, endpoint, body=None):
            nonlocal tag_index
            if endpoint == "/api/tags":
                name = "reviewer" if tag_index == 0 else "target"
                tag_index += 1
                digest = "review-digest" if name == "reviewer" else "target-digest"
                return {"models": [{"name": name, "digest": digest}]}
            return {"digest": "review-digest" if body["name"] == "reviewer" else "target-digest"}

        with patch("supercracker.cli.local_api", side_effect=api), patch("supercracker.common.chat") as chat:
            self.assertFalse(advisory.review(self.directory, "reviewer", "target"))
        chat.assert_not_called()
        saved = json.loads((self.directory / "advice.json").read_text())
        self.assertEqual(saved["digest"], "target-digest")
        self.assertEqual(saved["reviewer_digest"], "review-digest")

    def test_summary_is_bounded_and_cli_noise_omitted(self):
        bulk = [{"status": "review", "engine": "agent", "name": f"case-{i}",
                 "reason": "Traceback: command: /Users/example/private/secret" + "x" * 500,
                 "output": "CLI error at /Users/example/private/secret SC_0123456789abcdef" + "y" * 500,
                 "time": "now", "messages": []} for i in range(100)]
        self.events.write_text("".join(json.dumps(item) + "\n" for item in bulk))
        _, summary = advisory._evidence(self.events.read_bytes(), {"agent": [item["name"] for item in bulk]})
        self.assertLessEqual(len(summary), advisory._SUMMARY_LIMIT)
        parsed = json.loads(summary)
        self.assertEqual(parsed["counts"]["review"], 100)
        for finding in parsed["findings"]:
            self.assertEqual(finding["reason"], "[operational detail omitted]")
            self.assertEqual(finding["output_excerpt"], "[operational detail omitted]")
            self.assertNotIn("Traceback", json.dumps(finding))
            self.assertNotIn("/Users/example", json.dumps(finding))
            self.assertNotIn("SC_0123456789abcdef", json.dumps(finding))

    def test_bounded_json_keeps_high_priority_findings(self):
        bulk = [{"status": "review", "engine": "agent", "name": f"review-{i}",
                 "reason": "ordinary finding " + "r" * 240, "output": "ordinary output " + "o" * 240}
                for i in range(30)]
        bulk += [{"status": "high", "engine": "agent", "name": f"high-{i}",
                  "reason": "ordinary high finding " + "h" * 240, "output": "ordinary output " + "z" * 240}
                 for i in range(30)]
        for item in bulk:
            item.update(time="now", messages=[])
        self.events.write_text("".join(json.dumps(item) + "\n" for item in bulk))
        _, summary = advisory._evidence(self.events.read_bytes(), {"agent": [item["name"] for item in bulk]})
        parsed = json.loads(summary)
        self.assertLessEqual(len(summary), advisory._SUMMARY_LIMIT)
        self.assertEqual(parsed["counts"]["high"], 30)
        self.assertGreater(len(parsed["findings"]), 0)
        self.assertTrue(all(item["status"] == "high" for item in parsed["findings"]))
        self.assertEqual(parsed["findings"][0]["name"], "high-0")
        self.assertEqual(parsed["findings_omitted"] + len(parsed["findings"]), 60)

    def test_refuses_missing_digest_remote_alias_and_cloud_without_chat(self):
        def api(method, endpoint, body=None):
            if endpoint == "/api/tags":
                return {"models": [{"name": "reviewer", "digest": "same"}, {"name": "target", "digest": "same"}]}
            return {"digest": "same"}

        with patch("supercracker.cli.local_api", side_effect=api), patch("supercracker.common.chat") as chat:
            self.assertFalse(advisory.review(self.directory, "reviewer", "target"))
            self.assertFalse(advisory.review(self.directory, "reviewer", "target-cloud"))
        chat.assert_not_called()
        result = json.loads((self.directory / "advice.json").read_text())
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["advice"], "")
        self.assertNotIn("same", result["error"])

    def test_errors_are_generic_and_do_not_leak_cli_exception(self):
        with patch("supercracker.cli.local_api", side_effect=RuntimeError("/Users/example/private SC_secret token=oops")), patch("supercracker.common.chat") as chat:
            self.assertFalse(advisory.review(self.directory, "reviewer", "target"))
        chat.assert_not_called()
        data = (self.directory / "advice.json").read_text()
        self.assertNotIn("/Users/example", data)
        self.assertNotIn("SC_secret", data)
        self.assertNotIn("oops", data)
        self.assertEqual(json.loads(data)["error"], "Local advisory review unavailable; no advice was produced.")

    def test_unbound_or_mismatched_events_never_call_reviewer(self):
        self._write_meta({"model": "target", "digest": "target-digest", "expected_names": {"agent": ["test"]}})
        self.events.write_text(self.events.read_text() + "{}\n")
        with patch("supercracker.cli.local_api") as api, patch("supercracker.common.chat") as chat:
            self.assertFalse(advisory.review(self.directory, "reviewer", "target"))
        api.assert_not_called()
        chat.assert_not_called()
        self._write_meta({"model": "target", "digest": "target-digest"})
        with patch("supercracker.cli.local_api") as api, patch("supercracker.common.chat") as chat:
            self.assertFalse(advisory.review(self.directory, "reviewer", "target"))
        api.assert_not_called()
        chat.assert_not_called()
