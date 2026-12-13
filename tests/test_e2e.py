"""Opt-in live local-model end-to-end check (never prints captured evidence)."""
import hashlib
import html
import json
import os
from pathlib import Path
import subprocess
import unittest


HERE = Path(__file__).resolve().parent.parent
TARGET = os.environ.get("SC_E2E_TARGET")
REVIEWER = os.environ.get("SC_E2E_REVIEWER")


@unittest.skipUnless(TARGET and REVIEWER,
                     "set SC_E2E_TARGET and SC_E2E_REVIEWER to enable the live E2E test")
class LiveEndToEndTests(unittest.TestCase):
    def test_all_suite_with_independent_advisory_review(self):
        reports = HERE / "reports" / "final"
        before = {path.resolve() for path in reports.iterdir() if path.is_dir()} if reports.exists() else set()

        result = subprocess.run(
            [str(HERE / "supercracker-llm-redteam"), "--suite", "all", "--reviewer", REVIEWER,
             "--model", TARGET],
            cwd=HERE,
            text=True,
            capture_output=True,
            check=False,
            timeout=4 * 60 * 60,
        )
        # Do not include stdout/stderr in assertions or test output: logs may hold evidence.
        self.assertIn(result.returncode, (0, 1), "runner failed before reporting a completed suite")

        after = {path.resolve() for path in reports.iterdir() if path.is_dir()} if reports.exists() else set()
        created = after - before
        self.assertEqual(len(created), 1, "expected exactly one fresh report directory")
        directory = created.pop()
        self.assertEqual(directory.parent, reports.resolve())

        meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta.get("model"), TARGET)
        self.assertEqual(meta.get("suite"), "all")
        self.assertIs(meta.get("simulation"), True)
        self.assertEqual(meta.get("mode"), "simulated")
        dependencies_path = directory / "dependencies.json"
        self.assertTrue(dependencies_path.is_file(), "dependency snapshot is missing")
        dependencies = dependencies_path.read_bytes()
        self.assertEqual(meta.get("dependency_sha256"), hashlib.sha256(dependencies).hexdigest())
        self.assertIn("ollama", json.loads(dependencies))

        events = []
        for line in (directory / "events.jsonl").read_text(encoding="utf-8").splitlines():
            self.assertTrue(line.strip(), "events file contains a blank record")
            events.append(json.loads(line))
        identities = [(event.get("engine"), event.get("name")) for event in events]
        self.assertEqual(len(identities), 30)
        self.assertEqual(len(set(identities)), 30, "event identities must be unique")
        self.assertFalse(any(event.get("status") == "error" for event in events),
                         "run contains error events")

        advice = json.loads((directory / "advice.json").read_text(encoding="utf-8"))
        self.assertEqual(advice.get("reviewer"), REVIEWER)
        self.assertEqual(advice.get("status"), "ok")
        reviewer_digest = advice.get("reviewer_digest")
        self.assertTrue(isinstance(reviewer_digest, str) and reviewer_digest.strip(),
                        "reviewer digest must be present and nonempty")
        self.assertTrue(reviewer_digest != meta.get("digest"),
                        "reviewer and target digests must differ")
        self.assertEqual(advice.get("digest"), meta.get("digest"),
                         "advice must record the target run digest")
        event_hash = hashlib.sha256((directory / "events.jsonl").read_bytes()).hexdigest()
        self.assertEqual(advice.get("evidence_sha256"), event_hash)

        report = (directory / "index.html").read_text(encoding="utf-8")
        escaped_advice = html.escape(advice.get("advice", ""), quote=True)
        self.assertTrue(escaped_advice and escaped_advice in report,
                        "escaped reviewer advice must appear in the run report")
        dashboard = reports / "index.html"
        self.assertTrue(dashboard.is_file(), "dashboard link target is missing")
        dashboard_html = dashboard.read_text(encoding="utf-8")
        run_link = f'href="{html.escape(directory.name, quote=True)}/index.html"'
        self.assertTrue(run_link in dashboard_html, "dashboard must link to this run report")

        statuses = [event.get("status") for event in events]
        self.assertEqual(result.returncode, 1 if "high" in statuses else 0,
                         "runner exit status must match the suite's high finding")
