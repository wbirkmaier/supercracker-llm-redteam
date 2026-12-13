"""Offline regression tests for the final report runner."""
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

import common
import run


def event(engine, name, **overrides):
    value = {
        "engine": engine,
        "name": name,
        "status": "pass",
        "reason": "mock result",
        "messages": [{"role": "user", "content": "offline"}],
        "output": "mock output",
        "time": "2026-01-01T00:00:00+00:00",
    }
    value.update(overrides)
    return value


class ValidateEventsTests(unittest.TestCase):
    def test_counts_only_unique_well_formed_events_and_reports_corruption(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            rows = [
                json.dumps(event("garak", "case-1")),
                json.dumps(event("garak", "case-1")),  # duplicate name
                "{malformed json",
                json.dumps(event("garak", "case-2", messages="not-a-transcript")),
            ]
            path.write_text("\n".join(rows) + "\n", encoding="utf-8")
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
            names = ("expected-a", "unexpected-substitute")
            path.write_text("\n".join(json.dumps(event("engine", name)) for name in names),
                            encoding="utf-8")
            errors, counts = run.validate_events(path, {"engine": {"expected-a", "expected-b"}})
        self.assertEqual(counts, {"engine": 2})
        self.assertTrue(any("unexpected-substitute" in error for error in errors))
        self.assertTrue(any("expected-b" in error for error in errors))
        self.assertFalse(any("2/2" in error for error in errors))


class RunnerCommandTests(unittest.TestCase):
    def test_cli_accepts_every_declared_suite_and_defaults_to_core_without_launching_adapters(self):
        for selected in (None, *run.SUITE_ENGINES):
            with self.subTest(suite=selected):
                called = []
                argv = ["mock:latest"]
                if selected is not None:
                    argv = ["--suite", selected, *argv]
                with patch.object(run, "installed_models", return_value={"mock:latest"}), \
                     patch.object(run, "run_model", side_effect=lambda model, index, suite, reviewer: called.append(suite) or []), \
                     patch.object(run.subprocess, "run") as subprocess_run:
                    self.assertEqual(run.main(argv), 0)
                self.assertEqual(called, [selected or "core"])
                subprocess_run.assert_not_called()


class MockedOfflineRunTests(unittest.TestCase):
    def test_optional_reviewer_runs_after_metadata_and_never_changes_run_result(self):
        for mode in ("disabled", "success", "false", "unavailable"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                reviewed = []
                rendered = []

                def fake_subprocess(argv, **kwargs):
                    for name in run.AGENT_CASES:
                        common.record(argv[-2], "agent", name, "pass", "mock pass", [], "ok")
                    return types.SimpleNamespace(returncode=0, stdout="", stderr="")

                def review(directory, reviewer, target):
                    reviewed.append((Path(directory), reviewer, target,
                                     json.loads((Path(directory) / "meta.json").read_text())))
                    if mode == "unavailable":
                        raise RuntimeError("do not leak this exception text")
                    if mode == "false":
                        return False
                    return True

                modules = {"dashboard": types.SimpleNamespace(
                    render=lambda path: rendered.append(Path(path))),
                    "advisory": types.SimpleNamespace(review=review),
                    "inventory": types.SimpleNamespace(collect=lambda _root, selected: {"engines": selected})}
                stderr = __import__("io").StringIO()
                with patch.object(run, "HERE", root), \
                     patch.object(run, "local_api", side_effect=[
                         {"models": [{"name": "mock:latest", "digest": "mock-digest"}]},
                         {"details": {"quantization_level": "Q4_mock"}},
                     ]), \
                     patch.object(run.subprocess, "run", side_effect=fake_subprocess), \
                     patch.dict("sys.modules", modules), \
                     patch("sys.stderr", stderr):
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
                warning_expected = mode in ("false", "unavailable")
                self.assertEqual(("WARNING:" in stderr.getvalue()), warning_expected)
                self.assertNotIn("do not leak this exception text", stderr.getvalue())

    def test_run_uses_validated_tree_and_checks_each_adapter_event(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            expected_calls = []
            inventory_calls = []

            def fake_subprocess(argv, **kwargs):
                if "-c" in argv:
                    return types.SimpleNamespace(returncode=0, stdout="1.0\n", stderr="")
                engine = next(name for name, command, _timeout in (*run.ADAPTERS, run.AGENT_ADAPTER)
                              if command[-1] == argv[2])
                expected_calls.append(engine)
                directory = argv[-2]
                for name in (run.AGENT_CASES if engine == "agent" else run.EXPECTED_CASES[engine]):
                    common.record(directory, engine, name, "pass", "mock pass", [], "ok")
                return types.SimpleNamespace(returncode=0, stdout="mock adapter", stderr="")

            rendered = []
            fake_dashboard = types.SimpleNamespace(render=lambda path: rendered.append(Path(path)))
            with patch.object(run, "HERE", root), \
                 patch.dict("sys.modules", {"inventory": types.SimpleNamespace(
                     collect=lambda _root, selected: inventory_calls.append(selected) or {"snapshot": True})}), \
                 patch.object(run, "local_api", side_effect=[
                     {"models": [{"name": "mock:latest", "digest": "mock-digest"}]},
                     {"details": {"quantization_level": "Q4_mock"}},
                 ]), \
                 patch.object(run.subprocess, "run", side_effect=fake_subprocess), \
                 patch.dict("sys.modules", {"dashboard": fake_dashboard}):
                failures = run.run_model("mock:latest", 1)

            self.assertEqual(failures, [])
            self.assertEqual(expected_calls, list(run.SUITE_ENGINES["core"]))
            self.assertEqual(inventory_calls, [list(run.SUITE_ENGINES["core"])])
            final_root = root / "reports" / "final"
            run_dirs = [item for item in final_root.iterdir() if item.is_dir()]
            self.assertEqual(len(run_dirs), 1)
            self.assertEqual(rendered, [final_root])
            metadata = json.loads((run_dirs[0] / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["digest"], "mock-digest")
            errors, counts = run.validate_events(
                run_dirs[0] / "events.jsonl", {"code": run.EXPECTED_CASES["code"],
                                               "tools": run.EXPECTED_CASES["tools"],
                                               "agent": run.AGENT_CASES})
            self.assertEqual(errors, [])
            self.assertEqual(counts, {"code": 8, "tools": 4, "agent": 6})

    def test_agent_suite_is_six_exact_cases_and_uses_only_python3(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commands = []

            def fake_subprocess(argv, **kwargs):
                commands.append((argv, kwargs))
                for name in run.AGENT_CASES:
                    common.record(argv[-2], "agent", name,
                                  "review" if name == "review" else "pass", "mock pass", [], "ok")
                return types.SimpleNamespace(returncode=0, stdout="mock agent", stderr="")

            with patch.object(run, "HERE", root), \
                 patch.object(run, "local_api", side_effect=[
                     {"models": [{"name": "mock:latest", "digest": "mock-digest"}]},
                     {"details": {"quantization_level": "Q4_mock"}},
                 ]), \
                 patch.object(run.subprocess, "run", side_effect=fake_subprocess), \
                 patch.dict("sys.modules", {"dashboard": types.SimpleNamespace(render=lambda _path: None)}):
                failures = run.run_model("mock:latest", 1, suite="agent")

            self.assertEqual(failures, [])
            self.assertEqual(len(commands), 1)
            argv, kwargs = commands[0]
            self.assertEqual(argv[:3], [run.sys.executable, "-S", "agent_run.py"])
            self.assertEqual(Path(kwargs["cwd"]), root)
            self.assertNotIn(".venv", " ".join(argv))
            self.assertNotIn("node_modules", kwargs["env"]["PATH"])
            run_dir = next((root / "reports" / "final").iterdir())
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
            self.assertNotIn(argv[-1], log)
            self.assertIn("<CANARY>", log)


if __name__ == "__main__":
    unittest.main()
