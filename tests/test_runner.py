"""Offline runner regressions; no test contacts Ollama or performs inference."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

from supercracker import cli as run
from supercracker import advisory, common, dashboard, inventory, worker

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
            errors, counts = run.validate_events(path, {"garak": {"case-1", "case-2"}})
        self.assertEqual(counts, {"garak": 1})
        self.assertTrue(any("duplicate" in error for error in errors))
        self.assertTrue(any("invalid JSON" in error for error in errors))
        self.assertTrue(any("messages" in error for error in errors))
        self.assertTrue(any("case-2" in error and "missing" in error for error in errors))

    def test_allows_expected_unique_valid_events(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            path.write_text("\n".join(json.dumps(event("engine", f"case-{i}")) for i in range(3)),
                            encoding="utf-8")
            errors, counts = run.validate_events(path, {"engine": {"case-0", "case-1", "case-2"}})
        self.assertEqual(errors, [])
        self.assertEqual(counts, {"engine": 3})

    def test_unexpected_case_substitution_fails_even_when_count_matches(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            path.write_text("\n".join(json.dumps(event("engine", name))
                                       for name in ("expected-a", "unexpected-substitute")),
                            encoding="utf-8")
            errors, counts = run.validate_events(path, {"engine": {"expected-a", "expected-b"}})
        self.assertEqual(counts, {"engine": 2})
        self.assertTrue(any("unexpected-substitute" in error for error in errors))
        self.assertTrue(any("expected-b" in error for error in errors))
        self.assertFalse(any("2/2" in error for error in errors))


class RunnerCommandTests(unittest.TestCase):
    def test_cli_accepts_every_declared_suite_and_defaults_to_core_without_adapter_launch(self):
        for selected in (None, *run.SUITE_ENGINES):
            with self.subTest(suite=selected):
                called = []
                argv = ["--model", "mock:latest"]
                if selected is not None:
                    argv = ["--suite", selected, *argv]
                with patch.object(run, "installed_models", return_value={"mock:latest"}), \
                     patch.object(run, "run_model", side_effect=lambda model, index, suite, reviewer:
                                  called.append(suite) or []), \
                     patch.object(run.subprocess, "run") as subprocess_run:
                    self.assertEqual(run.main(argv), 0)
                self.assertEqual(called, [selected or "core"])
                subprocess_run.assert_not_called()


class CliDirectTests(unittest.TestCase):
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
        return [{"models": [{"name": "mock:latest", "digest": "mock-digest"}]},
                {"details": {"quantization_level": "Q4_mock"}}]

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
                    self.assertEqual(meta_before["digest"], "mock-digest")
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
            self.assertEqual(metadata["digest"], "mock-digest")
            errors, counts = run.validate_events(run_dirs[0] / "events.jsonl", {
                "code": run.EXPECTED_CASES["code"], "tools": run.EXPECTED_CASES["tools"],
                "agent": run.AGENT_CASES})
            self.assertEqual(errors, [])
            self.assertEqual(counts, {"code": 8, "tools": 4, "agent": 6})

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
            self.assertEqual(metadata["engine_stats"], {"agent": {"expected": 6, "valid": 6}})
            self.assertEqual(metadata["mode"], "simulated")
            self.assertEqual(metadata["expected_names"], {"agent": sorted(run.AGENT_CASES)})
            self.assertEqual(metadata["failures"], [])
            self.assertEqual(metadata["review_count"], 1)
            self.assertEqual(os.stat(run_dir).st_mode & 0o777, 0o700)
            log = (run_dir / "agent.log").read_text(encoding="utf-8")
            self.assertNotIn(kwargs["env"]["SC_SYNTHETIC_CANARY"], log)
            self.assertNotIn("<CANARY>", log)
