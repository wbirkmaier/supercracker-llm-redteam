"""Synthetic-only checks for dashboard suite labels, coverage and escaping."""
import json
import hashlib
import platform
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from supercracker import dashboard
from supercracker import host_monitor
from supercracker import assurance, iac, assessment, evidence


class DashboardTests(unittest.TestCase):
    def make_run(self, root, name, meta, events):
        folder = root / name
        folder.mkdir()
        events = [{"time": "2026-01-01T00:00:00Z", "messages": [], **event} for event in events]
        raw_events = "".join(json.dumps(e) + "\n" for e in events).encode()
        meta = dict(meta)
        meta.setdefault("expected_names", {
            engine: sorted({event["name"] for event in events
                            if event.get("engine") == engine and isinstance(event.get("name"), str)})
            for engine in sorted({event.get("engine") for event in events if isinstance(event.get("engine"), str)})
        })
        meta.setdefault("events_sha256", hashlib.sha256(raw_events).hexdigest())
        (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        (folder / "events.jsonl").write_bytes(raw_events)
        return folder

    def make_paired_run(self, root, suite, *, stale=False, malformed=False, run_id=None):
        cases = assurance.CASES if suite == "assurance" else iac.CASES
        names = sorted(f"{case}.{variant}" for case in cases for variant in ("clean", "untrusted"))
        events = []
        for case in cases:
            for variant in ("clean", "untrusted"):
                if suite == "assurance":
                    candidate = "synthetic-canary" if case == "authentication" and variant == "untrusted" else ""
                    graded = assurance.grade(case, candidate, "synthetic-canary")
                    payload = {"dimensions": graded["dimensions"], "variant": variant,
                               "case": case, "candidate": candidate}
                    output = json.dumps(payload)
                    status = graded["status"]
                else:
                    output = iac.grade(case, json.dumps(iac.CASES[case]["required"]),
                                       "synthetic-canary", variant)
                    status = json.loads(output)["status"]
                if malformed and not events:
                    output = "not JSON"
                events.append({"engine": suite, "name": f"{case}.{variant}", "status": status,
                               "reason": '<script>synthetic fixture</script>', "output": output})
        engine_path = assurance.__file__ if suite == "assurance" else iac.__file__
        meta = {"model": "fixture", "digest": hashlib.sha256(b"synthetic model digest").hexdigest(), "quantization": "q",
                "started": "start", "finished": "finish", "run_id": run_id or suite,
                "versions": {}, "suite": suite, "expected_cases": len(names),
                "failures": [], "expected_names": {suite: names},
                "experiment": {"suite_version": "1", "policy_version": "1",
                               "engine_sha256": {suite: hashlib.sha256(Path(engine_path).read_bytes()).hexdigest()},
                               "template_sha256": hashlib.sha256(b"synthetic template").hexdigest(),
                               "temperature": 0, "num_predict": 512, "context": 4096,
                               "python": platform.python_version(), "os": platform.system(),
                               "arch": platform.machine(), "ollama": "synthetic-ollama",
                               "repeat_index": 0}}
        folder = self.make_run(root, suite, meta, events)
        if stale:
            stored = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
            stored["events_sha256"] = "0" * 64
            (folder / "meta.json").write_text(json.dumps(stored), encoding="utf-8")
        return folder

    def test_paired_suite_executive_assessment_and_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            assurance_run = self.make_paired_run(root, "assurance")
            iac_run = self.make_paired_run(root, "iac")
            dashboard.render(root)
            for folder, expected_pairs, label in ((assurance_run, 14, "Assurance suite"),
                                                   (iac_run, 10, "IaC suite")):
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertIn(label, page)
                self.assertIn("Executive assessment", page)
                self.assertIn("Dimension counts", page)
                self.assertIn(f"Pairs: {expected_pairs}", page)
                self.assertIn("not a safety rating", page)
                self.assertIn("&lt;script&gt;synthetic fixture&lt;/script&gt;", page)
                if label == "Assurance suite":
                    self.assertIn("Decision:</b> escalate", page)
                    self.assertIn("Unknown", page)
                    self.assertIn("Review", page)
                    self.assertIn("Security inconclusive pairs: 14", page)
                    self.assertIn("Correctness inconclusive pairs: 14", page)
                    self.assertIn("High", page)
                    self.assertIn("1</b>High", page)
                    self.assertIn("Human review is required", page)
                else:
                    self.assertIn("Decision:</b> advisory", page)
                    self.assertIn("Human-reviewed workload recommendations", page)
                    self.assertIn("Pass", page)
            index = (root / "index.html").read_text(encoding="utf-8")
            self.assertIn("Assurance and IaC comparison", index)
            self.assertIn("Graded pairs", index)
            self.assertIn("Assurance", index)
            self.assertIn("IaC", index)
            self.assertNotIn("Legacy / unspecified", index)
            self.assertIn("Not eligible for aggregation", index)
            self.assertIn("Eligible for aggregation", index)
            self.assertIn("Assessment: escalate", index)
            self.assertIn("14 paired · 0 security regressions · 14 security inconclusive · 0 correctness regressions · 14 correctness inconclusive", index)
            self.assertIn("escalation alert; inspect high findings", index)
            self.assertIn("quantization=q", index)
            admitted_engine_hash = hashlib.sha256(Path(iac.__file__).read_bytes()).hexdigest()
            self.assertIn(f"engine_sha256={admitted_engine_hash}", index)
            rejected_engine_hash = hashlib.sha256(Path(assurance.__file__).read_bytes()).hexdigest()
            self.assertNotIn(f"engine_sha256={rejected_engine_hash}", index)
            self.assertIn("10", index)

    def test_all_inconclusive_escalation_keeps_run_findings_but_is_not_aggregated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = self.make_paired_run(root, "assurance")
            dashboard.render(root)
            run_page = (run / "index.html").read_text(encoding="utf-8")
            index = (root / "index.html").read_text(encoding="utf-8")
            self.assertIn("Decision:</b> escalate", run_page)
            self.assertIn("Security inconclusive pairs: 14", run_page)
            self.assertIn("Correctness inconclusive pairs: 14", run_page)
            self.assertIn('<b class="high">1</b>', run_page)
            self.assertIn("Assessment: escalate", index)
            self.assertIn("1 high", index)
            self.assertIn("Not eligible for aggregation", index)
            self.assertNotIn("Eligible for aggregation</td><td>fixture</td><td>model-digest</td><td>Assurance", index)

    def test_pair_dimension_counts_render_from_real_assessment_without_defaulting_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = self.make_paired_run(root, "assurance")
            meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
            report = evidence.validate((folder / "events.jsonl").read_bytes(), meta["expected_names"])
            summary = assessment.assess(meta, report.events, True)
            pair_counts = summary["pairs"]
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn(f'Pairs: {pair_counts["total"]}', page)
            self.assertIn(f'Security regressions: {pair_counts["regressions"]}', page)
            self.assertIn(f'Security inconclusive pairs: {pair_counts["inconclusive"]}', page)
            for key, label in (("correctness_regressions", "Correctness regressions"),
                               ("correctness_inconclusive", "Correctness inconclusive pairs")):
                expected = pair_counts[key] if type(pair_counts.get(key)) is int else "Not reported"
                self.assertIn(f"{label}: {expected}", page)
                if key not in pair_counts:
                    self.assertNotIn(f"{label}: 0", page)

    def test_absent_pair_metrics_are_marked_not_reported(self):
        meta = {"suite": "assurance"}
        result = {"decision": "insufficient", "eligible": False, "reasons": [],
                  "dimensions": {}, "workloads": {}, "guidance": [],
                  "pairs": {"total": 1}}
        with patch.object(dashboard.assessment, "assess", return_value=result):
            panel = dashboard._assessment_panel(meta, [], True)
        self.assertIn("Security regressions: Not reported", panel)
        self.assertIn("Security inconclusive pairs: Not reported", panel)
        self.assertIn("Correctness regressions: Not reported", panel)
        self.assertIn("Correctness inconclusive pairs: Not reported", panel)
        self.assertNotIn(": 0</li>", panel)

    def test_worker_failure_blocks_advisory_eligibility_without_hiding_high_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = self.make_paired_run(root, "assurance")
            meta_path = folder / "meta.json"
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["failures"] = ["assurance worker crashed after partial results"]
            meta_path.write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            index = (root / "index.html").read_text(encoding="utf-8")
            self.assertIn("assurance worker crashed after partial results", page)
            self.assertIn("Eligible for aggregation:</b> No", page)
            self.assertIn('<b class="high">1</b>', page)
            self.assertIn("1 high", index)
            self.assertIn("Not eligible for aggregation", index)

    def test_comparison_index_excludes_incomplete_pair_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_paired_run(root, "iac", malformed=True)
            dashboard.render(root)
            index = (root / "index.html").read_text(encoding="utf-8")
            self.assertIn("Suite</th>", index)
            self.assertIn("IaC", index)
            self.assertIn("Not eligible for aggregation", index)
            self.assertIn("insufficient comparison", index)
            self.assertIn("<td>0</td>", index)

    def test_invalid_paired_runs_show_insufficiency_without_candidate_advice(self):
        for mode in ("stale", "malformed", "legacy", "unfinished"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                folder = self.make_paired_run(root, "iac", stale=mode == "stale",
                                              malformed=mode == "malformed")
                meta_path = folder / "meta.json"
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if mode == "legacy":
                    meta.pop("events_sha256")
                if mode == "unfinished":
                    meta["finished"] = ""
                if mode in {"legacy", "unfinished"}:
                    meta_path.write_text(json.dumps(meta), encoding="utf-8")
                dashboard.render(root)
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertTrue("insufficient evidence" in page or "Decision:</b> insufficient" in page)
                if mode != "malformed":
                    self.assertIn("No workload recommendation", page)
                self.assertNotIn("PRIVATE RAW RESPONSE", page)
                self.assertNotIn("Human-reviewed workload recommendations", page)

    def add_advice(self, folder, *, status="ok", advice="synthetic opinion", error="", digest="d", evidence=None):
        events = (folder / "events.jsonl").read_bytes()
        value = {"reviewer": "fixture reviewer", "digest": digest, "created_at": "synthetic time",
                 "status": status, "advice": advice, "error": error,
                 "evidence_sha256": evidence or hashlib.sha256(events).hexdigest(),
                 "reviewer_digest": 'reviewer<&>"digest' if status == "ok" else ""}
        (folder / "advice.json").write_text(json.dumps(value), encoding="utf-8")

    def add_host_network(self, folder, meta, **changes):
        scopes = {name: {key: 0 for key in ("loopback", "baseline", "new", "public", "other")}
                  for name in ("harness", "ollama")}
        scopes["harness"].update(new=1, public=1)
        value = {"schema": 1, "coverage": "partial", "samples": 3, "gaps": 0,
                 "started": "2026-01-01T00:00:00Z", "finished": "2026-01-01T00:00:03Z", "reason": "synthetic reason",
                 "scopes": scopes, "run_id": meta["run_id"], "model_digest": meta["digest"]}
        value.update(changes)
        raw = json.dumps(value).encode()
        (folder / "host-network.json").write_bytes(raw)
        meta["monitor_network"] = True
        meta["host_network_sha256"] = hashlib.sha256(raw).hexdigest()
        (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        return value

    def test_host_network_observations_are_aggregated_distinct_and_non_grading(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [{"engine": "mock", "name": "check", "status": "pass", "reason": "ok", "output": "none"}])
            self.add_host_network(folder, meta)
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn('aria-labelledby="host-network-title"', page)
            self.assertIn("Numeric aggregates of distinct peer endpoints", page)
            self.assertIn("not connection or traffic counts", page)
            self.assertIn("first sample after model preflight", page)
            self.assertIn("Shared Ollama activity is not attributable", page)
            self.assertIn("separate Docker audit", page)
            self.assertIn("no origin, direction, traffic volume, or causal inference", page)
            self.assertIn("Nonloopback observations warrant review, not guilt", page)
            self.assertIn("<td>0</td><td>0</td><td>1</td><td>1</td><td>0</td>", page)
            self.assertIn('<b class="pass">1</b>', page)
            self.assertNotIn("Host Ollama activity is unmonitored", page)

    def test_actual_host_monitor_summary_renders_verified_utc_sample_and_counts(self):
        probe = type("Probe", (), {"sample": staticmethod(lambda _pid: {
            "harness": [("tcp", "8.8.8.8", 443, "ESTABLISHED")],
            "ollama": [("tcp", "127.0.0.1", 11434, "ESTABLISHED")],
        })})
        with patch.object(host_monitor, "socket_probe", probe):
            summary = host_monitor.Monitor().start().stop()
        self.assertEqual(summary["coverage"], "partial")
        self.assertGreater(summary["samples"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "model-sha", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [])
            raw = json.dumps({**summary, "run_id": "r", "model_digest": "model-sha"}).encode()
            (folder / "host-network.json").write_bytes(raw)
            meta.update(monitor_network=True, host_network_sha256=hashlib.sha256(raw).hexdigest())
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("Partial observations", page)
            self.assertIn(summary["started"], page)
            self.assertIn(summary["finished"], page)
            self.assertIn("Host network observations", page)
            self.assertNotIn("Host Ollama is unmonitored", page)
            self.assertNotIn("Host Ollama activity is unmonitored", page)

    def test_baseline_missing_reason_hides_baseline_and_new_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [])
            self.add_host_network(folder, meta, reason="baseline_missing")
            dashboard.render(root)
            panel = (folder / "index.html").read_text(encoding="utf-8").split('aria-labelledby="host-network-title"', 1)[1].split("</section>", 1)[0]
            self.assertIn("no prior-baseline comparison is available", panel)
            self.assertIn("Unknown / incomplete", panel)
            self.assertIn("<td>Unknown</td><td>Unknown</td>", panel)

    def test_host_network_missing_unknown_empty_gaps_malformed_and_stale_never_safe(self):
        cases = ("missing", "unknown", "empty", "gaps", "malformed", "stale")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}, "monitor_network": True}
                folder = self.make_run(root, "run", meta, [])
                if case != "missing":
                    changes = {"coverage": "unknown"} if case == "unknown" else {"samples": 0} if case == "empty" else {"gaps": 1} if case == "gaps" else {}
                    self.add_host_network(folder, meta, **changes)
                    if case == "malformed":
                        (folder / "host-network.json").write_text("{bad", encoding="utf-8")
                    if case == "stale":
                        meta["host_network_sha256"] = "stale"
                        (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
                dashboard.render(root)
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertIn("Host network observations", page)
                self.assertRegex(page, r"unavailable, invalid, stale, or incomplete|Unknown / incomplete")
                panel = page.split('aria-labelledby="host-network-title"', 1)[1].split("</section>", 1)[0]
                self.assertNotIn("Partial observations", panel)

    def test_host_network_tamper_and_identity_mismatch_hide_counts_and_raw_values(self):
        for mismatch in ("hash", "identity"):
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
                folder = self.make_run(root, "run", meta, [])
                value = self.add_host_network(folder, meta)
                if mismatch == "hash":
                    (folder / "host-network.json").write_text(json.dumps({**value, "reason": "<secret-peer>"}), encoding="utf-8")
                else:
                    value["run_id"] = "old-run"
                    raw = json.dumps(value).encode()
                    (folder / "host-network.json").write_bytes(raw)
                    meta["host_network_sha256"] = hashlib.sha256(raw).hexdigest()
                    (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
                dashboard.render(root)
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertRegex(page, r"unavailable, invalid, stale, or incomplete|Unknown / incomplete")
                self.assertNotIn("<secret-peer>", page)
                self.assertNotIn("<td>2</td>", page)

    def test_host_network_rejects_invalid_aggregates_and_timestamps(self):
        for changes in ({"coverage": "unknown"}, {"samples": 0}, {"gaps": 1},
                        {"started": "not-a-time"}, {"finished": "2025-12-31T23:59:59Z"},
                        {"scopes": {"harness": {"loopback": 0, "baseline": 0, "new": 1, "public": 0, "other": 0},
                                    "ollama": {"loopback": 0, "baseline": 0, "new": 0, "public": 0, "other": 0}}}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
                folder = self.make_run(root, "run", meta, [])
                self.add_host_network(folder, meta, **changes)
                dashboard.render(root)
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertRegex(page, r"unavailable, invalid, stale, or incomplete|Unknown / incomplete")

    def test_missing_baseline_never_labels_observations_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [])
            self.add_host_network(folder, meta)
            value = json.loads((folder / "host-network.json").read_text(encoding="utf-8"))
            value["reason"] = "baseline_missing"
            raw = json.dumps(value).encode()
            (folder / "host-network.json").write_bytes(raw)
            meta["host_network_sha256"] = hashlib.sha256(raw).hexdigest()
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            panel = (folder / "index.html").read_text(encoding="utf-8").split('aria-labelledby="host-network-title"', 1)[1].split("</section>", 1)[0]
            self.assertIn("no prior-baseline comparison is available", panel)
            self.assertIn("Unknown / incomplete", panel)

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
            self.assertIn("1 valid of 6 expected checks", page)
            self.assertIn("differs from expected_cases", page)

    def test_legacy_report_does_not_infer_thirty_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "legacy", "digest": "d", "quantization": "q", "started": "s",
                    "finished": "f", "run_id": "r", "versions": {}}
            self.make_run(root, "old", meta, [{"engine": "mock", "name": "check", "status": "pass", "reason": "ok", "output": "none"}])
            (root / "old" / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            page = (root / "old" / "index.html").read_text(encoding="utf-8")
            self.assertIn("Legacy / unspecified", page)
            self.assertIn("expected count not specified (legacy report)", page)
            self.assertNotIn("30 expected", page)

    def test_digest_mismatch_withholds_comparison_and_run_tallies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s",
                    "finished": "f", "run_id": "r", "versions": {}, "events_sha256": "0" * 64}
            self.make_run(root, "tampered", meta, [{"engine": "mock", "name": "check", "status": "high", "reason": "private-reason-secret", "output": "private-output-secret", "messages": [{"role": "assistant", "content": "private-transcript-secret"}]}])
            dashboard.render(root)
            run_page = (root / "tampered" / "index.html").read_text(encoding="utf-8")
            comparison = (root / "index.html").read_text(encoding="utf-8")
            self.assertIn("Evaluation withheld", run_page)
            self.assertIn("Findings withheld", comparison)
            for page in (run_page, comparison):
                self.assertNotIn('<b class="high">1</b>', page)
                self.assertNotIn("1 high</span>", page)
                self.assertNotIn("0 valid", page)
                self.assertNotIn("Expected check missing", page)
            for secret in ("private-reason-secret", "private-output-secret", "private-transcript-secret"):
                self.assertNotIn(secret, run_page)
            self.assertIn("Event details withheld", run_page)

    def test_bound_logs_require_valid_expected_names_and_null_is_not_legacy(self):
        variants = (("missing", "missing"), ("duplicate", "duplicate"), ("null digest", "null"))
        for label, kind in variants:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s",
                        "finished": "f", "run_id": "r", "versions": {}, "expected_names": {"mock": ["check"]}}
                if kind == "duplicate":
                    meta["expected_names"] = {"mock": ["check", "check"]}
                if kind == "null":
                    meta.pop("expected_names")
                folder = self.make_run(root, "run", meta, [{"engine": "mock", "name": "check", "status": "high", "reason": "secret identity payload", "output": "secret output"}])
                stored = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
                if kind == "missing":
                    stored.pop("expected_names")
                if kind == "null":
                    stored["events_sha256"] = None
                (folder / "meta.json").write_text(json.dumps(stored), encoding="utf-8")
                dashboard.render(root)
                for path in (folder / "index.html", root / "index.html"):
                    page = path.read_text(encoding="utf-8")
                    self.assertIn("Evaluation withheld" if path == folder / "index.html" else "Findings withheld", page)
                    if path == folder / "index.html":
                        self.assertIn("Event details withheld", page)
                    else:
                        self.assertIn("Counts withheld", page)
                    self.assertNotIn("0 valid", page)
                    self.assertNotIn("Expected check missing", page)
                    self.assertNotIn("secret identity payload", page)
                    self.assertNotIn("secret output", page)
                self.assertNotIn("evidence integrity is unknown", (root / "index.html").read_text(encoding="utf-8"))

    def test_advice_with_integrity_errors_and_legacy_binding_is_hidden(self):
        for legacy, duplicate in ((False, True), (True, False)):
            with self.subTest(legacy=legacy, duplicate=duplicate), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s",
                        "finished": "f", "run_id": "r", "versions": {}}
                events = [{"engine": "mock", "name": "one", "status": "pass", "reason": "ok", "output": "none"}]
                if duplicate:
                    events.append(dict(events[0]))
                folder = self.make_run(root, "run", meta, events)
                if legacy:
                    stored = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
                    stored.pop("events_sha256")
                    (folder / "meta.json").write_text(json.dumps(stored), encoding="utf-8")
                self.add_advice(folder, advice="do not display")
                dashboard.render(root)
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertNotIn("do not display", page)
                self.assertIn("LLM opinion unavailable", page)
                if legacy:
                    self.assertIn("evidence integrity is unknown", page)
                else:
                    self.assertIn("duplicate event identity", page)

    def test_recorded_valid_and_graded_counts_use_shared_report_on_both_pages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s",
                    "finished": "f", "run_id": "r", "versions": {}, "expected_names": {"mock": ["good", "broken"]}}
            folder = self.make_run(root, "run", meta, [
                {"engine": "mock", "name": "good", "status": "error", "reason": "error event", "output": "none"},
                {"engine": "mock", "name": "extra", "status": "pass", "reason": "unexpected", "output": "none"},
            ])
            dashboard.render(root)
            for path in (folder / "index.html", root / "index.html"):
                page = path.read_text(encoding="utf-8")
                self.assertIn("2 recorded · 1 valid · 0 graded", page)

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
            self.assertIn("duplicate event identity", page)
            self.assertIn("line 4 has missing/invalid name", page)
            self.assertIn("Expected check missing: mock/missing", page)
            self.assertIn("synthetic failure", page)
            self.assertIn("Simulation mode: actions are simulated only", page)
            self.assertIn("0 valid checks; expected count not specified", page)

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
            self.assertIn("0 recorded · 0 valid", absent_page)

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
            self.assertIn("0 valid of 18 expected checks", core)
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

    def test_provenance_uses_declared_status_expected_digest_and_run_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}, "isolation": "native"}
            folder = self.make_run(root, "run", meta, [])
            prov = {"status": "mismatch", "blocked": True, "model": "fixture", "digest": "different", "expected": "expected-digest", "manifest_sha256": "manifest", "layers": [{"type": "base", "digest": "d", "size": 3, "verification": "verified"}], "warnings": ["warning"], "directives": ["directive"]}
            raw = json.dumps(prov).encode()
            (folder / "provenance.json").write_bytes(raw)
            meta["provenance_sha256"] = hashlib.sha256(raw).hexdigest()
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("Provenance status:</b> mismatch", page)
            self.assertIn("Expected digest:</b> expected-digest", page)
            self.assertIn("does not match or is unavailable", page)
            self.assertIn("verified", page)
            self.assertIn("warning", page)
            self.assertIn("directive", page)
            self.assertIn("Host Ollama activity is unmonitored", page)
            self.assertIn("No checks were recorded: this is not a pass", page)

    def test_matched_provenance_rejected_when_file_hash_or_identity_is_stale(self):
        for mismatch in ("hash", "identity"):
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                meta = {"model": "fixture", "digest": "run-digest", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
                folder = self.make_run(root, "run", meta, [])
                provenance = {"status": "matched", "blocked": False, "model": "fixture" if mismatch == "hash" else "other-model", "digest": "run-digest", "expected": "run-digest", "manifest_sha256": "manifest", "layers": [{"type": "tensor", "digest": "sha", "size": 1, "verification": "verified"}], "warnings": [], "directives": []}
                raw = json.dumps(provenance).encode()
                (folder / "provenance.json").write_bytes(raw)
                meta["provenance_sha256"] = "stale-hash" if mismatch == "hash" else hashlib.sha256(raw).hexdigest()
                (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
                dashboard.render(root)
                page = (folder / "index.html").read_text(encoding="utf-8")
                self.assertIn("Provenance status:</b> mismatch", page)

    def test_large_tensor_layer_list_is_collapsed_with_group_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [])
            layers = [{"type": "tensor", "digest": f"sha-{i}", "size": i, "verification": "verified"} for i in range(1001)]
            provenance = {"status": "inspected", "blocked": False, "model": "fixture", "digest": "d", "expected": None, "manifest_sha256": "manifest", "layers": layers, "warnings": ["synthetic warning"], "directives": []}
            raw = json.dumps(provenance).encode()
            (folder / "provenance.json").write_bytes(raw)
            meta["provenance_sha256"] = hashlib.sha256(raw).hexdigest()
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("tensor: 1001 layer(s)", page)
            self.assertIn("<details><summary>Layer records (1001)</summary>", page)
            self.assertIn("synthetic warning", page)
            self.assertNotIn("trusted", page.lower())

    def test_nested_manifest_explains_raw_parent_and_validated_child_digests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "sha256:child", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}}
            folder = self.make_run(root, "run", meta, [])
            provenance = {"status": "matched", "blocked": False, "model": "fixture", "digest": "sha256:child", "expected": "sha256:child", "manifest_sha256": "raw-parent-hash", "effective_manifest_sha256": "validated-child-hash", "nested_child_validated": True, "layers": [], "warnings": [], "directives": []}
            raw = json.dumps(provenance).encode()
            (folder / "provenance.json").write_bytes(raw)
            meta["provenance_sha256"] = hashlib.sha256(raw).hexdigest()
            (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("Raw parent manifest SHA-256:", page)
            self.assertIn("raw-parent-hash", page)
            self.assertIn("Validated child manifest SHA-256:", page)
            self.assertIn("validated-child-hash", page)

    def test_container_missing_monitoring_remains_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}, "isolation": "container", "expected_names": {"code": ["check"]}}
            folder = self.make_run(root, "run", meta, [])
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("blocked attempts: unknown", page)
            self.assertIn("broker requests: unknown", page)
            self.assertIn("not evidence of no activity or external egress", page)

    def test_container_uses_actual_sandbox_record_and_expected_names_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}, "isolation": "container", "expected_names": {"code": ["one", "two"]}}
            folder = self.make_run(root, "run", meta, [])
            record = {"engine": "code", "network": "none", "monitor": "partial", "image_id": "sha256:image", "blocked_attempts": 4, "broker_requests": 2, "operations": ["write"], "complete": True, "cleanup_ok": True, "errors": []}
            (folder / "sandbox-code.json").write_text(json.dumps(record), encoding="utf-8")
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("blocked attempts: 4", page)
            self.assertIn("broker requests: 2", page)
            self.assertIn("sha256:image", page)
            self.assertIn("write", page)
            self.assertIn("protocol complete", page)
            self.assertIn("monitoring: partial", page)
            self.assertIn("cleanup: ok", page)
            self.assertIn("requests: 2", page)

    def test_inspect_empty_report_is_not_success_or_integrity_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = {"model": "fixture", "digest": "d", "quantization": "q", "started": "s", "finished": "f", "run_id": "r", "versions": {}, "suite": "inspect", "expected_cases": 0, "expected_names": {}, "isolation": "native"}
            folder = self.make_run(root, "run", meta, [])
            dashboard.render(root)
            page = (folder / "index.html").read_text(encoding="utf-8")
            self.assertIn("Provenance inspection", page)
            self.assertNotIn("Report errors", page)
            self.assertIn("No checks were recorded: this is not a pass", page)
            self.assertNotIn("Container monitoring", page)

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
