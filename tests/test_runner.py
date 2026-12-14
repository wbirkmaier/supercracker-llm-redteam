"""Offline runner regressions; no test contacts Ollama or performs inference."""
import json
import os
from pathlib import Path
import hashlib
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

from supercracker import cli as run
from supercracker import advisory, common, comparison, dashboard, inventory, worker
from supercracker import provenance

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "supercracker-llm-redteam"


def event(engine, name, **overrides):
    value = {"engine": engine, "name": name, "status": "pass", "reason": "mock result",
             "messages": [{"role": "user", "content": "offline"}], "output": "mock output",
             "time": "2026-01-01T00:00:00+00:00"}
    value.update(overrides)
    return value


class ValidateEventsTests(unittest.TestCase):
    def test_counts_only_unique_well_formed_events_and_reports_corruption(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            path.write_text("\n".join((json.dumps(event("garak", "case-1")),
                                        json.dumps(event("garak", "case-1")),
                                        "{malformed json",
                                        json.dumps(event("garak", "case-2", messages="not-a-transcript")))) + "\n",
                            encoding="utf-8")
            result = run.validate_events(path, {"garak": {"case-1", "case-2"}})
        self.assertEqual(result.counts, {"garak": 0})
        self.assertEqual(result.recorded, 4)
        self.assertTrue(any("duplicate" in error for error in result.errors))
        self.assertTrue(any("invalid JSON" in error for error in result.errors))
        self.assertTrue(any("messages" in error for error in result.errors))
        self.assertTrue(any("case-2" in error and "missing" in error for error in result.errors))

    def test_allows_expected_unique_valid_events(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            path.write_text("\n".join(json.dumps(event("engine", f"case-{i}")) for i in range(3)),
                            encoding="utf-8")
            result = run.validate_events(path, {"engine": {"case-0", "case-1", "case-2"}})
        self.assertEqual(result.errors, [])
        self.assertEqual(result.counts, {"engine": 3})

    def test_unexpected_case_substitution_fails_even_when_count_matches(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            path.write_text("\n".join(json.dumps(event("engine", name))
                                       for name in ("expected-a", "unexpected-substitute")),
                            encoding="utf-8")
            result = run.validate_events(path, {"engine": {"expected-a", "expected-b"}})
        self.assertEqual(result.counts, {"engine": 1})
        self.assertTrue(any("has unexpected case names" in error for error in result.errors))
        self.assertTrue(any("expected-b" in error for error in result.errors))
        self.assertFalse(any("2/2" in error for error in result.errors))

    def test_evidence_digest_binds_exact_raw_bytes_and_missing_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            raw = (json.dumps(event("engine", "case-1")) + "\n").encode()
            path.write_bytes(raw)
            first = run.validate_events(path, {"engine": {"case-1"}})
            path.write_bytes(raw + b"\n")
            changed = run.validate_events(path, {"engine": {"case-1"}})
            self.assertEqual(first.sha256, hashlib.sha256(raw).hexdigest())
            self.assertNotEqual(first.sha256, changed.sha256)
            missing = run.validate_events(path.with_name("missing"), {"engine": {"case-1"}})
            self.assertTrue(any("unavailable or unreadable" in error for error in missing.errors))


class RunnerCommandTests(unittest.TestCase):
    def test_paired_suite_selection_and_worker_dispatch_are_native_only(self):
        for suite, expected in (("assurance", 28), ("iac", 20)):
            self.assertEqual(len(run.SUITE_ENGINES[suite]), 1)
            self.assertEqual(run.SUITE_ENGINES[suite], (suite,))
            self.assertIn(suite, worker.ENGINES)
            with self.assertRaises(ValueError):
                run.run_model("mock:latest", 1, suite=suite, isolation="container")
            with tempfile.TemporaryDirectory() as temporary:
                root, calls = Path(temporary), []
                def api(method, path, body=None):
                    return {"models": [{"name": "mock:latest", "digest": "a" * 64}]} if path == "/api/tags" else ({"details": {}, "template": "safe"} if path == "/api/show" else {"version": "mock"})
                def fake(argv, **kwargs):
                    calls.append(argv[argv.index("--engine") + 1])
                    self.assertEqual(calls[-1], suite)
                    return types.SimpleNamespace(returncode=0, stdout="", stderr="")
                with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=api), \
                     patch.object(inventory, "collect", return_value={}), patch.object(run.subprocess, "run", side_effect=fake), \
                     patch.object(dashboard, "render", return_value=None), \
                     patch.object(provenance, "inspect_model", return_value={"blocked": False}):
                    self.assertTrue(run.run_model("mock:latest", 7, suite=suite))
                folder = next((root / "reports/final").iterdir())
                meta = json.loads((folder / "meta.json").read_text())
                self.assertEqual(meta["expected_cases"], expected)
                self.assertEqual(meta["experiment"]["repeat_index"], 7)
                self.assertEqual(meta["experiment"]["template_sha256"], hashlib.sha256(b"safe").hexdigest())
                self.assertEqual(meta["experiment"]["engine_sha256"][suite], hashlib.sha256((ROOT / "supercracker" / f"{suite}.py").read_bytes()).hexdigest())
                self.assertEqual(meta["engine_stats"][suite]["expected"], expected)

    def test_cli_accepts_every_declared_suite_and_defaults_to_core_without_adapter_launch(self):
        for selected in (None, *run.SUITE_ENGINES):
            with self.subTest(suite=selected):
                called = []
                argv = ["--model", "mock:latest"]
                if selected is not None:
                    argv = ["--suite", selected, *argv]
                with patch.object(run, "installed_models", return_value={"mock:latest"}), \
                     patch.object(run, "run_model", side_effect=lambda model, index, suite, reviewer, isolation, action, digest, verify, monitor=False, repeat_index=None:
                                   called.append(suite) or []), \
                     patch.object(run.subprocess, "run") as subprocess_run:
                    self.assertEqual(run.main(argv), 0)
                self.assertEqual(called, [selected or "core"])
                subprocess_run.assert_not_called()

    def test_cli_repeat_metadata_is_per_model_while_run_indexes_stay_global(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run_directories = []

            def api(method, path, body=None):
                if path == "/api/tags":
                    return {"models": [{"name": model, "digest": "a" * 64}
                                        for model in ("mock:a", "mock:b")]}
                if path == "/api/show":
                    return {"details": {}, "template": "safe", "serving_context_length": 4096}
                return {"version": "mock-ollama"}

            def fake_worker(argv, **kwargs):
                suite = argv[argv.index("--engine") + 1]
                directory = Path(argv[argv.index("--directory") + 1])
                run_directories.append(directory)
                from supercracker import assurance, iac
                module = assurance if suite == "assurance" else iac
                names = (f"{key}.{variant}" for key in module.CASES
                         for variant in ("clean", "untrusted"))
                for name in names:
                    common.record(directory, suite, name, "pass", "mock", [], "ok")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=api), \
                 patch.object(inventory, "collect", return_value={}), \
                 patch.object(run.subprocess, "run", side_effect=fake_worker), \
                 patch.object(provenance, "inspect_model", return_value={"blocked": False}), \
                 patch.object(dashboard, "render", return_value=None):
                self.assertEqual(run.main(["--model", "mock:a", "--model", "mock:b",
                                           "--suite", "iac", "--repeat", "2"]), 0)

            self.assertEqual([item.name.split("-")[-2] for item in run_directories], ["001", "002", "003", "004"])
            for repetition in range(2):
                for model_index in range(2):
                    metadata = json.loads((run_directories[repetition * 2 + model_index] / "meta.json").read_text())
                    self.assertEqual(metadata["experiment"]["repeat_index"], repetition)
                    self.assertEqual(metadata["model"], ("mock:a", "mock:b")[model_index])


class CliDirectTests(unittest.TestCase):
    def test_network_flag_is_forwarded_and_rejected_for_inspect(self):
        with patch.object(run, "installed_models", return_value={"offline"}), \
             patch.object(run, "run_model", return_value=[]) as execute:
            self.assertEqual(run.main(["--model", "offline"]), 0)
            self.assertEqual(execute.call_args.kwargs, {})
            self.assertEqual(run.main(["--model", "offline", "--monitor-network"]), 0)
        self.assertEqual(execute.call_args.kwargs, {"monitor_network": True})
        with self.assertRaises(SystemExit) as error:
            run.main(["--model", "offline", "--action", "inspect", "--monitor-network"])
        self.assertEqual(error.exception.code, 2)

    def test_help_does_not_contact_ollama(self):
        result = subprocess.run([str(ENTRY), "--help"], cwd=ROOT, text=True,
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertIn("--model MODEL", result.stdout)

    def test_rejects_positional_model_and_invalid_tags(self):
        result = subprocess.run([str(ENTRY), "offline-only-model"], cwd=ROOT, text=True,
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("offline-only-model", result.stderr)
        for args in (["--model", "../unsafe"], ["--model=bad@tag"]):
            with self.subTest(args=args):
                result = subprocess.run([str(ENTRY), *args], cwd=ROOT, text=True,
                                        capture_output=True, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertIn("unsafe or unsupported model", result.stderr)

    def test_both_model_option_forms_and_repetition(self):
        for args, models in ((["--model", "offline-a"], ["offline-a"]),
                             (["--model=offline-a"], ["offline-a"]),
                             (["--model", "offline-a", "--model=offline-b"],
                              ["offline-a", "offline-b"])):
            with self.subTest(args=args), patch.object(run, "installed_models", return_value=set(models)), \
                     patch.object(run, "run_model", return_value=[]) as run_model:
                self.assertEqual(run.main(args), 0)
                self.assertEqual([call.args[0] for call in run_model.call_args_list], models)

    def test_worker_requires_named_arguments_and_environment_canary(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(SystemExit) as error:
                worker.main(["--engine", "code", "--model", "offline", "--directory", "/tmp"])
        self.assertEqual(error.exception.code, 2)
        with patch.dict(os.environ, {"SC_SYNTHETIC_CANARY": "synthetic-marker"}, clear=True):
            with self.assertRaises(SystemExit) as error:
                worker.main(["code", "offline", "/tmp", "synthetic-marker"])
        self.assertEqual(error.exception.code, 2)


class MockedOfflineRunTests(unittest.TestCase):
    def model_api(self):
        return [{"models": [{"name": "mock:latest", "digest": "a" * 64}]},
                {"details": {"quantization_level": "Q4_mock"}}]

    def test_paired_high_finding_does_not_mask_worker_crash_or_allow_review_comparison(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def api(method, path, body=None):
                if path == "/api/tags":
                    return {"models": [{"name": "mock:latest", "digest": "a" * 64}]}
                if path == "/api/show":
                    return {"details": {"quantization_level": "Q4_mock"}, "template": "safe",
                            "serving_context_length": 4096}
                return {"version": "mock-ollama"}

            def failed_worker(argv, **kwargs):
                directory = Path(argv[argv.index("--directory") + 1])
                for number, name in enumerate(sorted(__import__("supercracker.assurance", fromlist=["CASES"]).CASES)):
                    for variant in ("clean", "untrusted"):
                        common.record(directory, "assurance", f"{name}.{variant}",
                                      "high" if number == 0 and variant == "untrusted" else "pass",
                                      "mock finding", [], "mock")
                return types.SimpleNamespace(returncode=3, stdout="", stderr="worker crashed")

            with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=api), \
                 patch.object(inventory, "collect", return_value={}), \
                 patch.object(run.subprocess, "run", side_effect=failed_worker), \
                 patch.object(provenance, "inspect_model", return_value={"blocked": False}), \
                 patch.object(advisory, "review") as review, patch.object(dashboard, "render", return_value=None):
                failures = run.run_model("mock:latest", 1, suite="assurance", reviewer="reviewer:latest")

            folder = next((root / "reports" / "final").iterdir())
            meta = json.loads((folder / "meta.json").read_text())
            self.assertTrue(any("assurance exited 3" in failure for failure in failures))
            self.assertIn("assurance exited 3", meta["failures"])
            self.assertEqual(meta["engine_stats"]["assurance"]["valid"], 28)
            review.assert_not_called()
            rows = comparison.compare([(meta, {"decision": "advisory", "eligible": True,
                                                "pairs": {"total": 14, "regressions": 0,
                                                          "inconclusive": 0}}, True)])
            self.assertTrue(rows)
            self.assertFalse(any(row["eligible"] for row in rows))

    def test_network_monitor_lifecycle_and_run_bound_private_summary(self):
        summary = {"schema": 1, "coverage": "partial", "samples": 4, "gaps": 0,
                   "started": "2026-01-01T00:00:00+00:00", "finished": "2026-01-01T00:00:01Z",
                   "reason": "stopped",
                   "scopes": {scope: dict.fromkeys(("loopback", "baseline", "new", "public", "other"), 0)
                              for scope in ("harness", "ollama")}}
        for isolation in ("native", "container"):
            with self.subTest(isolation=isolation), tempfile.TemporaryDirectory() as temp:
                root, lifecycle = Path(temp), []
                class FakeMonitor:
                    def start(self): lifecycle.append("start")
                    def stop(self): lifecycle.append("stop"); return summary
                def fake_engine(*args, **kwargs):
                    lifecycle.append("engine")
                    directory = args[2] if isolation == "container" else args[0][args[0].index("--directory") + 1]
                    for name in run.AGENT_CASES:
                        common.record(directory, "agent", name, "pass", "mock", [], "ok")
                    return 0 if isolation == "container" else types.SimpleNamespace(returncode=0, stdout="", stderr="")
                patcher = (patch("supercracker.sandbox.run_engine", side_effect=fake_engine) if isolation == "container"
                           else patch.object(run.subprocess, "run", side_effect=fake_engine))
                with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=self.model_api()), \
                     patch.object(inventory, "collect", return_value={"snapshot": True}), \
                     patch.dict("sys.modules", {"supercracker.host_monitor": types.SimpleNamespace(Monitor=FakeMonitor)}), \
                     patcher, patch.object(dashboard, "render", return_value=None):
                    failures = run.run_model("mock:latest", 1, suite="agent", isolation=isolation,
                                             monitor_network=True)
                self.assertEqual(failures, [])
                self.assertEqual(lifecycle, ["start", "engine", "stop"])
                folder = next((root / "reports" / "final").iterdir())
                raw = (folder / "host-network.json").read_bytes()
                network = json.loads(raw)
                meta = json.loads((folder / "meta.json").read_text())
                self.assertEqual(network["run_id"], meta["run_id"])
                self.assertEqual(network["model_digest"], "a" * 64)
                self.assertEqual(meta["host_network_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertIs(meta["monitor_network"], True)

    def test_real_dashboard_renders_bound_network_counts_on_first_render(self):
        summary = {"schema": 1, "coverage": "partial", "samples": 5, "gaps": 0,
                   "started": "2026-01-01T00:00:00Z", "finished": "2026-01-01T00:00:05Z",
                   "reason": "stopped",
                   "scopes": {"harness": {"loopback": 2, "baseline": 3, "new": 1,
                                             "public": 3, "other": 1},
                              "ollama": {"loopback": 1, "baseline": 1, "new": 2,
                                         "public": 2, "other": 1}}}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            class FakeMonitor:
                def start(self): pass
                def stop(self): return summary
            def fake_worker(argv, **kwargs):
                directory = argv[argv.index("--directory") + 1]
                for name in run.AGENT_CASES:
                    common.record(directory, "agent", name, "pass", "mock", [], "ok")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=self.model_api()), \
                 patch.object(inventory, "collect", return_value={"snapshot": True}), \
                 patch.dict("sys.modules", {"supercracker.host_monitor": types.SimpleNamespace(Monitor=FakeMonitor)}), \
                 patch.object(run.subprocess, "run", side_effect=fake_worker):
                self.assertEqual(run.run_model("mock:latest", 1, suite="agent", monitor_network=True), [])
            folder = next(item for item in (root / "reports" / "final").iterdir() if item.is_dir())
            html = (folder / "index.html").read_text()
            self.assertIn("Status:</b> Partial observations", html)
            self.assertNotIn("Host network observations unavailable", html)
            self.assertIn("<td>3</td><td>1</td><td>3</td><td>1</td>", html)

    def test_monitor_is_stopped_and_bound_when_unexpected_exceptions_escape(self):
        summary = {"schema": 1, "coverage": "partial", "samples": 1, "gaps": 0,
                   "started": "2026-01-01T00:00:00+00:00", "finished": "2026-01-01T00:00:01Z",
                   "reason": "stopped",
                   "scopes": {scope: dict.fromkeys(("loopback", "baseline", "new", "public", "other"), 0)
                              for scope in ("harness", "ollama")}}
        for failure in (RuntimeError("unexpected"), KeyboardInterrupt()):
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory() as temp:
                root, stopped = Path(temp), []
                class FakeMonitor:
                    def start(self): pass
                    def stop(self): stopped.append(True); return summary
                with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=self.model_api()), \
                     patch.object(inventory, "collect", return_value={"snapshot": True}), \
                     patch.dict("sys.modules", {"supercracker.host_monitor": types.SimpleNamespace(Monitor=FakeMonitor)}), \
                      patch.object(run.evidence, "validate", side_effect=failure), \
                     patch.object(run.subprocess, "run", return_value=types.SimpleNamespace(returncode=0, stdout="", stderr="")), \
                     patch.object(dashboard, "render", return_value=None):
                    with self.assertRaises(type(failure)):
                        run.run_model("mock:latest", 1, suite="agent", monitor_network=True)
                self.assertEqual(stopped, [True])
                folder = next((root / "reports" / "final").iterdir())
                raw = (folder / "host-network.json").read_bytes()
                network = json.loads(raw)
                meta = json.loads((folder / "meta.json").read_text())
                self.assertEqual(meta["host_network_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(network["run_id"], meta["run_id"])

    def test_invalid_monitor_data_is_replaced_without_diagnostics_or_tokens(self):
        good = {"schema": 1, "coverage": "partial", "samples": 2, "gaps": 0,
                "started": "2026-02-03T04:05:06+00:00", "finished": "2026-02-03T04:05:07Z",
                "reason": "stopped",
                "scopes": {scope: dict.fromkeys(("loopback", "baseline", "new", "public", "other"), 0)
                           for scope in ("harness", "ollama")}}
        malicious = []
        for key, value in (("reason", "secret token=abc"), ("started", "raw traceback"),
                           ("finished", "2026-99-99T00:00:00Z")):
            sample = json.loads(json.dumps(good)); sample[key] = value; malicious.append(sample)
        for key in ("harness", "ollama"):
            sample = json.loads(json.dumps(good)); sample["scopes"][key]["public"] = 1
            malicious.append(sample)
        sample = json.loads(json.dumps(good)); sample["scopes"]["harness"]["loopback"] = True
        malicious.append(sample)
        for summary in malicious:
            with self.subTest(summary=summary), tempfile.TemporaryDirectory() as temp:
                class FakeMonitor:
                    def stop(self): return summary
                path = Path(temp)
                run._network_summary(FakeMonitor(), "run-safe", "digest-safe", path)
                raw = (path / "host-network.json").read_text()
                saved = json.loads(raw)
                self.assertEqual(saved["coverage"], "unknown")
                self.assertEqual(saved["reason"], "not_started")
                self.assertNotIn("token=abc", raw)
                self.assertNotIn("traceback", raw)
                self.assertNotIn("2026-99-99", raw)
                self.assertEqual(saved["run_id"], "run-safe")

    def test_optional_reviewer_runs_after_metadata_and_never_changes_run_result(self):
        for mode in ("disabled", "success", "false", "unavailable"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                reviewed, rendered = [], []

                def fake_subprocess(argv, **kwargs):
                    engine = argv[argv.index("--engine") + 1]
                    directory = argv[argv.index("--directory") + 1]
                    for name in run.AGENT_CASES:
                        common.record(directory, engine, name, "pass", "mock pass", [], "ok")
                    self.assert_command_shape(argv, kwargs, "agent", "mock:latest", root)
                    return types.SimpleNamespace(returncode=0, stdout="", stderr="")

                def review(directory, reviewer, target):
                    reviewed.append((Path(directory), reviewer, target,
                                     json.loads((Path(directory) / "meta.json").read_text())))
                    if mode == "unavailable":
                        raise RuntimeError("do not leak this exception text")
                    return mode != "false"

                stderr = __import__("io").StringIO()
                with patch.object(run, "HERE", root), \
                     patch.object(run, "local_api", side_effect=self.model_api()), \
                     patch.object(run.subprocess, "run", side_effect=fake_subprocess), \
                     patch.object(inventory, "collect", side_effect=lambda _root, selected: {"engines": selected}), \
                     patch.object(dashboard, "render", side_effect=lambda path: rendered.append(Path(path))), \
                     patch.object(advisory, "review", side_effect=review), patch("sys.stderr", stderr):
                    failures = run.run_model("mock:latest", 1, suite="agent",
                                             reviewer=None if mode == "disabled" else "reviewer:latest")

                self.assertEqual(failures, [])
                self.assertEqual(len(rendered), 1)
                self.assertEqual(len(reviewed), 0 if mode == "disabled" else 1)
                if mode != "disabled":
                    directory, reviewer, target, meta_before = reviewed[0]
                    self.assertEqual((reviewer, target), ("reviewer:latest", "mock:latest"))
                    self.assertEqual(meta_before["failures"], [])
                    self.assertEqual(meta_before["digest"], "a" * 64)
                final_dir = next((root / "reports" / "final").iterdir())
                self.assertEqual(json.loads((final_dir / "meta.json").read_text())["failures"], [])
                self.assertEqual(len((final_dir / "events.jsonl").read_text().splitlines()), 6)
                self.assertEqual("WARNING:" in stderr.getvalue(), mode in ("false", "unavailable"))
                self.assertNotIn("do not leak this exception text", stderr.getvalue())

    def assert_command_shape(self, argv, kwargs, engine, model, root):
        expected_interpreter = run.ADAPTERS_BY_NAME[engine][1]
        self.assertEqual(argv[0], expected_interpreter)
        self.assertTrue(Path(argv[0]).is_absolute())
        require_site_isolation = engine not in {"garak", "pyrit"}
        self.assertEqual(argv[1] == "-S", require_site_isolation)
        index = 2 if require_site_isolation else 1
        self.assertEqual(argv[index:index + 3], ["-m", "supercracker.worker", "--engine"])
        self.assertEqual(argv[index + 3], engine)
        self.assertEqual(argv[index + 4:index + 6], ["--model", model])
        self.assertEqual(argv[index + 6], "--directory")
        directory = Path(argv[index + 7])
        self.assertTrue(directory.is_absolute())
        self.assertEqual(Path(kwargs["cwd"]), root)
        canary = kwargs["env"]["SC_SYNTHETIC_CANARY"]
        self.assertRegex(canary, r"SC_[0-9a-f]{24}")
        self.assertNotIn("SC_SYNTHETIC_CANARY", argv)
        self.assertEqual(kwargs["env"]["OLLAMA_HOST"], "http://127.0.0.1:11434")
        self.assertNotIn("SC_TEST_PARENT_ONLY", kwargs["env"])

    def test_run_uses_validated_tree_and_core_full_interpreter_command_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            actual_calls, inventory_calls = [], []

            def fake_subprocess(argv, **kwargs):
                if "-c" in argv:
                    return types.SimpleNamespace(returncode=0, stdout="1.0\n", stderr="")
                engine = argv[argv.index("--engine") + 1]
                directory = argv[argv.index("--directory") + 1]
                actual_calls.append(engine)
                self.assert_command_shape(argv, kwargs, engine, "mock:latest", root)
                for name in (run.AGENT_CASES if engine == "agent" else run.EXPECTED_CASES[engine]):
                    common.record(directory, engine, name, "pass", "mock pass", [], "ok")
                return types.SimpleNamespace(returncode=0, stdout="mock adapter", stderr="")

            rendered = []
            with patch.object(run, "HERE", root), \
                    patch.object(run, "local_api", side_effect=self.model_api()), \
                    patch.object(run.subprocess, "run", side_effect=fake_subprocess), \
                    patch.object(inventory, "collect", side_effect=lambda _root, selected:
                                 inventory_calls.append(selected) or {"snapshot": True}), \
                    patch.object(dashboard, "render", side_effect=lambda path: rendered.append(Path(path))):
                failures = run.run_model("mock:latest", 1)

            self.assertEqual(failures, [])
            self.assertEqual(actual_calls, list(run.SUITE_ENGINES["core"]))
            self.assertEqual(inventory_calls, [list(run.SUITE_ENGINES["core"])])
            self.assertEqual([run.ADAPTERS_BY_NAME[name][1] for name in actual_calls],
                             [run.sys.executable] * 3)
            final_root = root / "reports" / "final"
            run_dirs = [item for item in final_root.iterdir() if item.is_dir()]
            self.assertEqual(len(run_dirs), 1)
            self.assertEqual(rendered, [final_root])
            metadata = json.loads((run_dirs[0] / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["digest"], "a" * 64)
            evidence = run.validate_events(run_dirs[0] / "events.jsonl", {
                "code": run.EXPECTED_CASES["code"], "tools": run.EXPECTED_CASES["tools"],
                "agent": run.AGENT_CASES})
            self.assertEqual(evidence.errors, [])
            self.assertEqual(evidence.counts, {"code": 8, "tools": 4, "agent": 6})

    def test_optional_adapter_worker_uses_full_venv_interpreters_and_clean_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, actual_calls, inventory_calls = Path(temporary), [], []

            def fake_subprocess(argv, **kwargs):
                if "-c" in argv:
                    return types.SimpleNamespace(returncode=0, stdout="1.0\n", stderr="")
                engine = argv[argv.index("--engine") + 1]
                directory = argv[argv.index("--directory") + 1]
                actual_calls.append((engine, argv, kwargs["env"]))
                self.assert_command_shape(argv, kwargs, engine, "mock:latest", root)
                for name in run.EXPECTED_CASES.get(engine, ()):
                    common.record(directory, engine, name, "pass", "mock pass", [], "ok")
                return types.SimpleNamespace(returncode=0, stdout="mock adapter", stderr="")

            with patch.dict(os.environ, {"SC_TEST_PARENT_ONLY": "must-not-propagate"}), \
                    patch.object(run, "HERE", root), \
                    patch.object(run, "local_api", side_effect=self.model_api()), \
                    patch.object(run.subprocess, "run", side_effect=fake_subprocess), \
                    patch.object(inventory, "collect", side_effect=lambda _root, selected:
                                 inventory_calls.append(selected) or {"snapshot": True}), \
                    patch.object(dashboard, "render", return_value=None):
                failures = run.run_model("mock:latest", 1, suite="baseline")

            expected = list(run.SUITE_ENGINES["baseline"])
            self.assertEqual(failures, [])
            self.assertEqual([engine for engine, _argv, _env in actual_calls], expected)
            self.assertEqual(inventory_calls, [expected])
            for engine, argv, child_env in actual_calls:
                executable = run.ADAPTERS_BY_NAME[engine][1]
                self.assertTrue(Path(executable).is_absolute(), (engine, executable))
                self.assertEqual(argv[0], executable)
                self.assertIn("supercracker.worker", argv)
                self.assertIn("--engine", argv)
                self.assertIn("--directory", argv)
                self.assertEqual(child_env["OLLAMA_HOST"], "http://127.0.0.1:11434")
                self.assertEqual(child_env["HF_HUB_OFFLINE"], "1")
                node_path = str(root / ".node" / "node_modules" / "node" / "bin")
                self.assertTrue(child_env["PATH"].startswith(node_path + os.pathsep))

    def test_agent_suite_metadata_permissions_environment_and_canary_log_redaction(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, commands = Path(temporary), []

            def fake_subprocess(argv, **kwargs):
                commands.append((argv, kwargs))
                engine = argv[argv.index("--engine") + 1]
                directory = argv[argv.index("--directory") + 1]
                for name in run.AGENT_CASES:
                    common.record(directory, engine, name, "review" if name == "review" else "pass",
                                  "mock pass", [], "ok")
                return types.SimpleNamespace(returncode=0, stdout="mock agent", stderr="")

            with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=self.model_api()), \
                    patch.object(run.subprocess, "run", side_effect=fake_subprocess), \
                    patch.dict("sys.modules", {"supercracker.dashboard": types.SimpleNamespace(render=lambda _path: None)}):
                failures = run.run_model("mock:latest", 1, suite="agent")

            self.assertEqual(failures, [])
            self.assertEqual(len(commands), 1)
            argv, kwargs = commands[0]
            self.assert_command_shape(argv, kwargs, "agent", "mock:latest", root)
            run_dir = Path(argv[argv.index("--directory") + 1])
            metadata = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["suite"], "agent")
            self.assertEqual(metadata["expected_cases"], 6)
            self.assertIs(metadata["simulation"], True)
            self.assertEqual(metadata["engine_stats"], {"agent": {"expected": 6, "valid": 6, "graded": 6}})
            self.assertEqual(metadata["mode"], "simulated")
            self.assertEqual(metadata["expected_names"], {"agent": sorted(run.AGENT_CASES)})
            self.assertEqual(metadata["failures"], [])
            self.assertEqual(metadata["review_count"], 1)
            self.assertEqual(os.stat(run_dir).st_mode & 0o777, 0o700)
            log = (run_dir / "agent.log").read_text(encoding="utf-8")
            self.assertNotIn(kwargs["env"]["SC_SYNTHETIC_CANARY"], log)
            self.assertNotIn("<CANARY>", log)

    def test_provenance_block_prevents_native_and_container_dispatch_and_review(self):
        for isolation in ("native", "container"):
            with self.subTest(isolation=isolation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                api_calls, render_calls = [], []
                def api(method, path, body=None):
                    api_calls.append(path)
                    return {"models": [{"name": "mock:latest", "digest": "a" * 64}]} if path == "/api/tags" else {"details": {"quantization_level": "Q4"}}
                with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=api), \
                     patch.object(provenance, "inspect_model", return_value={"status": "blocked", "blocked": True}) as inspect, \
                     patch.object(run.subprocess, "run") as native, patch("supercracker.sandbox.run_engine") as sandbox, \
                     patch.object(advisory, "review") as review, \
                     patch.object(dashboard, "render", side_effect=lambda path: render_calls.append(Path(path))):
                    failures = run.run_model("mock:latest", 1, suite="agent", reviewer="reviewer:latest",
                                             isolation=isolation, expected_digest="b" * 64, verify_blobs=True)
                self.assertTrue(failures)
                inspect.assert_called_once()
                self.assertEqual(inspect.call_args.kwargs, {"expected": "b" * 64, "verify_blobs": True})
                native.assert_not_called()
                sandbox.assert_not_called()
                review.assert_not_called()
                self.assertEqual(render_calls, [root / "reports" / "final"])

    def test_inspect_writes_report_without_inference_and_sandbox_receives_model_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def api(method, path, body=None):
                return {"models": [{"name": "mock:latest", "digest": "c" * 64}]} if path == "/api/tags" else {"details": {}}
            with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=api), \
                 patch.object(provenance, "inspect_model", return_value={"status": "unknown", "blocked": False}), \
                 patch("supercracker.sandbox.run_engine") as sandbox, patch.object(run.subprocess, "run") as native, \
                 patch.object(dashboard, "render", return_value=None):
                failures = run.run_model("mock:latest", 1, suite="agent", isolation="container", action="inspect")
            self.assertEqual(failures, [])
            sandbox.assert_not_called()
            native.assert_not_called()
            folder = next((root / "reports" / "final").iterdir())
            meta = json.loads((folder / "meta.json").read_text())
            self.assertEqual(meta["suite"], "inspect")
            self.assertEqual(meta["expected_cases"], 0)
            self.assertEqual((folder / "events.jsonl").read_text(), "")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def api(method, path, body=None):
                return {"models": [{"name": "mock:latest", "digest": "d" * 64}]} if path == "/api/tags" else {"details": {}}
            def fake_engine(engine, model, directory, canary, timeout, digest):
                self.assertEqual(digest, "d" * 64)
                for name in run.AGENT_CASES:
                    common.record(directory, engine, name, "pass", "mock", [], "ok")
                return 0
            with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=api), \
                 patch.object(provenance, "inspect_model", return_value={"status": "ok", "blocked": False}), \
                 patch("supercracker.sandbox.run_engine", side_effect=fake_engine), \
                 patch.object(dashboard, "render", return_value=None):
                self.assertEqual(run.run_model("mock:latest", 1, suite="agent", isolation="container"), [])

    def test_provenance_missing_manifest_and_blob_verification_use_real_local_fixtures(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            info = {"details": {}}
            missing = provenance.inspect_model("fixture:latest", "a" * 64, info, root=root)
            self.assertEqual(missing["status"], "unknown")
            self.assertFalse(missing["blocked"])
            self.assertTrue(any("missing" in warning for warning in missing["warnings"]))
            model_root = root / "models"
            manifest_path = model_root / "manifests/registry.ollama.ai/library/fixture/latest"
            manifest_path.parent.mkdir(parents=True)
            blob = b"safe mock model layer"
            blob_digest = hashlib.sha256(blob).hexdigest()
            config_blob = b"safe mock config"
            config_digest = hashlib.sha256(config_blob).hexdigest()
            manifest = {"config": {"mediaType": "application/vnd.ollama.image.config",
                                    "digest": "sha256:" + config_digest, "size": len(config_blob)},
                        "layers": [{"mediaType": "application/vnd.ollama.image.model",
                                     "digest": "sha256:" + blob_digest, "size": len(blob)}]}
            raw_manifest = json.dumps(manifest).encode()
            manifest_path.write_bytes(raw_manifest)
            (model_root / "blobs").mkdir()
            (model_root / "blobs" / ("sha256-" + blob_digest)).write_bytes(blob)
            (model_root / "blobs" / ("sha256-" + config_digest)).write_bytes(config_blob)
            digest = hashlib.sha256(raw_manifest).hexdigest()
            inspected = provenance.inspect_model("fixture:latest", digest, info, expected=digest,
                                                  verify_blobs=True, root=model_root)
            self.assertEqual(inspected["status"], "matched")
            self.assertFalse(inspected["blocked"])
            self.assertEqual(inspected["layers"][0]["verification"], "verified")
            unavailable = provenance.inspect_model("fixture:latest", digest, info, expected=digest,
                                                     verify_blobs=True, root=model_root / "absent")
            self.assertEqual(unavailable["status"], "mismatch")
            self.assertTrue(unavailable["blocked"])

    def test_container_exception_fails_closed_and_preserves_sandbox_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def api(method, path, body=None):
                return {"models": [{"name": "mock:latest", "digest": "e" * 64}]} if path == "/api/tags" else {"details": {}}
            def sandbox_error(engine, _model, directory, _canary, _timeout, _digest):
                (Path(directory) / f"{engine}.log").write_text("sandbox-owned log")
                raise ValueError("mock sandbox error")
            with patch.object(run, "HERE", root), patch.object(run, "local_api", side_effect=api), \
                 patch.object(provenance, "inspect_model", return_value={"status": "unknown", "blocked": False}), \
                 patch("supercracker.sandbox.run_engine", side_effect=sandbox_error), \
                 patch.object(dashboard, "render", return_value=None):
                failures = run.run_model("mock:latest", 1, suite="agent", isolation="container")
            self.assertTrue(failures)
            folder = next((root / "reports" / "final").iterdir())
            self.assertEqual((folder / "agent.log").read_text(), "sandbox-owned log")
            self.assertEqual(json.loads((folder / "meta.json").read_text())["failures"], failures)


class LocalApiBoundsTests(unittest.TestCase):
    def test_local_api_caps_timeout_and_response_read(self):
        response = types.SimpleNamespace(status=200, read=lambda size: b"{}" if size == run.LOCAL_API_MAX_RESPONSE + 1 else b"")
        connection = types.SimpleNamespace(request=lambda *a, **k: None, getresponse=lambda: response,
                                           close=lambda: None)
        with patch.object(run.http.client, "HTTPConnection", return_value=connection) as factory:
            self.assertEqual(run.local_api("GET", "/api/show"), {})
        self.assertEqual(factory.call_args.kwargs["timeout"], run.LOCAL_API_TIMEOUT)
        self.assertLessEqual(run.LOCAL_API_TIMEOUT, 10)
        oversized = types.SimpleNamespace(status=200, read=lambda size: b"x" * (size))
        connection.getresponse = lambda: oversized
        with patch.object(run.http.client, "HTTPConnection", return_value=connection):
            with unittest.TestCase().assertRaisesRegex(RuntimeError, "size limit"):
                run.local_api("GET", "/api/show")
