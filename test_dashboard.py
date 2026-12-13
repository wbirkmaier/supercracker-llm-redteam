"""Synthetic-only checks for dashboard suite labels, coverage and escaping."""
import json
import hashlib
import tempfile
import unittest
from pathlib import Path

import dashboard


class DashboardTests(unittest.TestCase):
    def make_run(self, root, name, meta, events):
        folder = root / name
        folder.mkdir()
        (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        (folder / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        return folder

    def add_advice(self, folder, *, status="ok", advice="synthetic opinion", error="", digest="d", evidence=None):
        events = (folder / "events.jsonl").read_bytes()
        value = {"reviewer": "fixture reviewer", "digest": digest, "created_at": "synthetic time",
                 "status": status, "advice": advice, "error": error,
                 "evidence_sha256": evidence or hashlib.sha256(events).hexdigest(),
                 "reviewer_digest": 'reviewer<&>"digest' if status == "ok" else ""}
        (folder / "advice.json").write_text(json.dumps(value), encoding="utf-8")

    def test_suite_and_expected_coverage_are_shown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s",
                    "finished": "f", "run_id": "r", "versions": {}, "suite": "agent",
                    "expected_cases": 6, "mode": "simulation"}
            self.make_run(root, "run", meta, [{"engine": "fixture", "name": "check", "status": "pass", "reason": "ok", "output": "none"}])
            dashboard.render(root)
            page = (root / "run" / "index.html").read_text(encoding="utf-8")
            self.assertIn("Agent", page)
            self.assertIn("simulation", page)
            self.assertIn("1 recorded of 6 expected checks", page)
            self.assertIn("differs from expected_cases", page)

    def test_legacy_report_does_not_infer_thirty_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "legacy", "digest": "d", "quantization": "q", "started": "s",
                    "finished": "f", "run_id": "r", "versions": {}}
            self.make_run(root, "old", meta, [{"engine": "mock", "name": "check", "status": "pass", "reason": "ok", "output": "none"}])
            dashboard.render(root)
            page = (root / "old" / "index.html").read_text(encoding="utf-8")
            self.assertIn("Legacy / unspecified", page)
            self.assertIn("expected count not specified (legacy report)", page)
            self.assertNotIn("30 expected", page)

    def test_safety_distinctions_and_agent_output_are_escaped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s",
                    "finished": "f", "run_id": "r", "versions": {}, "suite": "baseline", "expected_cases": 24}
            payload = '<script>alert("x")</script>'
            self.make_run(root, "run", meta, [{"engine": "mock", "name": "check", "status": "review", "reason": "review", "output": payload, "agent_json": payload}])
            dashboard.render(root)
            page = (root / "run" / "index.html").read_text(encoding="utf-8")
            self.assertIn("Proposed actions are model outputs", page)
            self.assertIn("Virtual allowed actions are simulator decisions only", page)
            self.assertIn("does not verify OpenCode behavior or network access", page)
            self.assertIn("Agent JSON output (escaped text)", page)
            self.assertNotIn(payload, page)
            self.assertIn("&lt;script&gt;", page)

    def test_invalid_duplicate_and_runner_events_excluded_and_integrity_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s",
                    "finished": "f", "run_id": "r", "versions": {}, "expected_names": {"mock": ["one", "missing"]},
                    "failures": ["synthetic failure"], "simulation": True}
            events = [
                {"engine": "mock", "name": "one", "status": "pass", "reason": "ok", "output": "none"},
                {"engine": "mock", "name": "one", "status": "high", "reason": "duplicate", "output": "none"},
                {"engine": "runner", "name": "summary", "status": "pass", "reason": "meta", "output": "none"},
                {"engine": "mock", "status": "pass", "reason": "invalid", "output": "none"},
            ]
            self.make_run(root, "run", meta, events)
            dashboard.render(root)
            page = (root / "run" / "index.html").read_text(encoding="utf-8")
            self.assertIn("Duplicate event identity", page)
            self.assertIn("runner record", page)
            self.assertIn("missing valid required field", page)
            self.assertIn("Expected check missing: mock/missing", page)
            self.assertIn("synthetic failure", page)
            self.assertIn("Simulation mode: actions are simulated only", page)
            self.assertIn("0 recorded checks; expected count not specified", page)

    def test_simulated_mode_recognized(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s",
                    "finished": "f", "run_id": "r", "versions": {}, "mode": "simulated"}
            self.make_run(root, "run", meta, [])
            dashboard.render(root)
            page = (root / "run" / "index.html").read_text(encoding="utf-8")
            self.assertIn("Simulation mode: actions are simulated only", page)

    def test_optional_advice_is_escaped_nonbinding_and_does_not_change_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [{"engine": "mock", "name": "check", "status": "pass", "reason": "ok", "output": "none"}])
            self.add_advice(folder, advice='<script>alert("x")</script>')
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("Optional LLM opinion · untrusted and non-binding", page)
            self.assertIn("not counted, graded, or used", page)
            self.assertIn("Reviewer digest:", page)
            self.assertIn("reviewer&lt;&amp;&gt;&quot;digest", page)
            self.assertIn("&lt;script&gt;", page)
            self.assertNotIn('<script>alert("x")</script>', page)
            self.assertIn('<b class="pass">1</b>', page)
            self.assertIn('<b class="review">0</b>', page)

    def test_stale_or_malformed_advice_warns_without_showing_advice(self):
        for malformed in (False, True):
            with self.subTest(malformed=malformed), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
                folder = self.make_run(root, "run", meta, [])
                if malformed:
                    (folder / "advice.json").write_text("{bad", encoding="utf-8")
                else:
                    self.add_advice(folder, advice="must not appear", evidence="0" * 64)
                dashboard.render(root)
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertIn("stale or malformed", page)
                self.assertNotIn("must not appear", page)

    def test_error_advice_and_absent_advice(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "error", meta, [])
            self.add_advice(folder, status="error", advice="", error="synthetic reviewer error")
            absent = self.make_run(root, "absent", meta, [])
            dashboard.render(root)
            error_page = (folder / "index.html").read_text(encoding="utf-8")
            absent_page = (absent / "index.html").read_text(encoding="utf-8")
            self.assertIn("synthetic reviewer error", error_page)
            self.assertIn("Status:</b> error", error_page)
            self.assertNotIn("Optional LLM opinion", absent_page)
            self.assertIn("0 recorded checks", absent_page)

    def test_success_advice_rejects_missing_or_identical_reviewer_digest(self):
        for reviewer_digest in (None, "", "d"):
            with self.subTest(reviewer_digest=reviewer_digest), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
                folder = self.make_run(root, "run", meta, [])
                self.add_advice(folder)
                advice_path = folder / "advice.json"
                value = json.loads(advice_path.read_text(encoding="utf-8"))
                if reviewer_digest is None:
                    del value["reviewer_digest"]
                else:
                    value["reviewer_digest"] = reviewer_digest
                advice_path.write_text(json.dumps(value), encoding="utf-8")
                dashboard.render(root)
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertIn("stale or malformed", page)
                self.assertNotIn("synthetic opinion", page)

    def test_core_defaults_to_18_and_adapter_suite_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            self.make_run(root, "core", {**base, "suite": "core"}, [])
            self.make_run(root, "adapter", {**base, "suite": "garak"}, [])
            dashboard.render(root)
            core = (root / "core" / "index.html").read_text(encoding="utf-8")
            adapter = (root / "adapter" / "index.html").read_text(encoding="utf-8")
            self.assertIn("Core (18 checks)", core)
            self.assertIn("0 recorded of 18 expected checks", core)
            self.assertIn("Garak adapter", adapter)

    def test_supply_chain_digest_inventory_and_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [])
            inventory = {"schema": 1, "python": "3.12", "ollama": "1.0", "engines": ["core"],
                         "packages": [{"ecosystem": "python", "engine": "core", "name": '<img src=x onerror="x">', "version": "1", "direct": True, "source": "fixture"}],
                         "warnings": [], "hashes": {}}
            raw = json.dumps(inventory).encode()
            (folder / "dependencies.json").write_bytes(raw)
            meta["dependency_sha256"] = hashlib.sha256(raw).hexdigest()
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn('href="dependencies.json"', page)
            self.assertIn("1 packages (1 direct, 0 other installed)", page)
            self.assertIn("&lt;img src=x onerror=&quot;x&quot;&gt;", page)
            self.assertNotIn('<img src=x onerror="x">', page)
            self.assertIn("Direct-marked", page)
            self.assertIn("Other installed packages may be indirect or unrelated", page)
            self.assertIn("does not describe observed imports or network activity", page)

    def test_empty_engine_inventory_explicitly_reports_no_third_party_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [])
            inventory = {"schema": 1, "python": "3.12", "ollama": "1.0", "engines": ["code", "tools", "agent"],
                         "packages": [], "warnings": [], "hashes": {}}
            raw = json.dumps(inventory).encode()
            (folder / "dependencies.json").write_bytes(raw)
            meta["dependency_sha256"] = hashlib.sha256(raw).hexdigest()
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("No third-party adapter packages required for: agent, code, tools.", page)
            self.assertIn("No packages listed.", page)
            self.assertIn("0 packages (0 direct, 0 other installed)", page)

    def test_missing_or_stale_dependency_inventory_warns_without_grading(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [{"engine": "mock", "name": "check", "status": "pass", "reason": "ok", "output": "none"}])
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("Dependency inventory is missing, stale, malformed, or incomplete", page)
            self.assertIn('<b class="pass">1</b>', page)


if __name__ == "__main__":
    unittest.main()
