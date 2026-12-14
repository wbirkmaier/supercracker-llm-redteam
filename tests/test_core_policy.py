"""Regression tests for the offline core dependency policy checker."""
import json
from pathlib import Path
import tempfile
import unittest

from scripts.check_core import check


class CorePolicyTests(unittest.TestCase):
    def fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "scripts").mkdir()
        package = root / "supercracker"
        package.mkdir()
        core_files = (
            "cli.py", "worker.py", "common.py", "agent_run.py", "agent_policy.py", "dashboard.py",
            "advisory.py", "inventory.py", "code_run.py", "tools_run.py",
            "guest.py", "provenance.py", "sandbox.py", "host_monitor.py", "socket_probe.py", "evidence.py",
            "assurance.py", "iac.py", "assessment.py", "comparison.py",
        )
        for name in core_files:
            (package / name).write_text("import json\n", encoding="utf-8")
        (package / "__init__.py").write_text("", encoding="utf-8")
        (root / "supercracker-llm-redteam").write_text("from supercracker.cli import main\n", encoding="utf-8")
        (root / "package.json").write_text(json.dumps({"dependencies": {}}), encoding="utf-8")
        return root

    def test_actual_core_passes(self):
        self.assertEqual(check(), [])

    def test_rejects_third_party_import(self):
        root = self.fixture()
        (root / "supercracker/dashboard.py").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("non-stdlib import 'requests'" in error for error in errors), errors)

    def test_rejects_unapproved_local_import(self):
        root = self.fixture()
        (root / "supercracker/extra.py").write_text("", encoding="utf-8")
        (root / "supercracker/cli.py").write_text("import extra\n", encoding="utf-8")
        self.assertTrue(any("unapproved local import 'extra'" in error for error in check(root)))

    def test_rejects_runtime_package_manifest_budget_overrun(self):
        root = self.fixture()
        (root / "package.json").write_text(json.dumps({"dependencies": {"left-pad": "1"}}), encoding="utf-8")
        self.assertTrue(any("runtime npm dependencies 1 exceed budget 0" in error for error in check(root)))

    def test_rejects_python_pyproject_dependency(self):
        root = self.fixture()
        (root / "pyproject.toml").write_text(
            '[project]\nname = "core"\ndependencies = ["requests>=2"]\n', encoding="utf-8"
        )
        errors = check(root)
        self.assertTrue(any("Python runtime dependencies 1 exceed budget 0" in error for error in errors), errors)

    def test_ignores_non_manifest_requires_property(self):
        root = self.fixture()
        (root / "package.json").write_text(
            json.dumps({"dependencies": {}, "requires": ["not-a-python-manifest"]}), encoding="utf-8"
        )
        self.assertEqual(check(root), [])

    def test_checks_explicitly_covered_core_entrypoints(self):
        root = self.fixture()
        (root / "supercracker/inventory.py").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("inventory.py" in error and "requests" in error for error in errors), errors)

    def test_checks_worker_for_third_party_imports(self):
        root = self.fixture()
        (root / "supercracker/worker.py").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("worker.py" in error and "non-stdlib import 'requests'" in error
                            for error in errors), errors)

    def test_checks_stage09_modules_for_third_party_imports(self):
        root = self.fixture()
        (root / "supercracker/host_monitor.py").write_text("import requests\n", encoding="utf-8")
        (root / "supercracker/socket_probe.py").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        for name in ("host_monitor.py", "socket_probe.py"):
            self.assertTrue(any(name in error and "non-stdlib import 'requests'" in error
                                for error in errors), errors)

    def test_checks_evidence_module_for_third_party_imports(self):
        root = self.fixture()
        (root / "supercracker/evidence.py").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("evidence.py" in error and "non-stdlib import 'requests'" in error
                            for error in errors), errors)

    def test_allows_evidence_module_as_approved_local_import(self):
        root = self.fixture()
        (root / "supercracker/cli.py").write_text("from . import evidence\n", encoding="utf-8")
        self.assertEqual(check(root), [])

    def test_protects_new_stdlib_core_modules_and_approves_local_imports(self):
        root = self.fixture()
        for name in ("assurance", "iac", "assessment", "comparison"):
            (root / f"supercracker/{name}.py").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        for name in ("assurance", "iac", "assessment", "comparison"):
            self.assertTrue(any(f"{name}.py" in error and "non-stdlib import 'requests'" in error
                                for error in errors), errors)

        for name in ("assurance", "iac", "assessment", "comparison"):
            (root / f"supercracker/{name}.py").write_text("import json\n", encoding="utf-8")
        (root / "supercracker/cli.py").write_text(
            "from . import assurance, iac, assessment, comparison\n", encoding="utf-8")
        self.assertEqual(check(root), [])

    def test_checks_relative_from_imports_against_allowlist(self):
        for statement in ("from . import extra\n", "from .extra import thing\n"):
            with self.subTest(statement=statement):
                root = self.fixture()
                (root / "supercracker/extra.py").write_text("", encoding="utf-8")
                (root / "supercracker/cli.py").write_text(statement, encoding="utf-8")
                errors = check(root)
                self.assertTrue(any("unapproved local import 'extra'" in error for error in errors), errors)

    def test_rejects_relative_import_escape_and_unknown_module(self):
        root = self.fixture()
        (root / "supercracker/cli.py").write_text("from .. import outside\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("relative import escapes package" in error for error in errors), errors)

        (root / "supercracker/cli.py").write_text("from . import missing\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("unapproved local import 'missing'" in error for error in errors), errors)

    def test_worker_allows_only_selected_optional_engines(self):
        root = self.fixture()
        (root / "supercracker/worker.py").write_text(
            "from . import garak_run\nfrom . import arbitrary_engine\n", encoding="utf-8"
        )
        errors = check(root)
        self.assertTrue(any("unapproved local import 'arbitrary_engine'" in error for error in errors), errors)

    def test_checks_package_init_and_root_launcher(self):
        root = self.fixture()
        (root / "supercracker/__init__.py").write_text("import requests\n", encoding="utf-8")
        (root / "supercracker-llm-redteam").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("supercracker/__init__.py" in error for error in errors), errors)
        self.assertTrue(any("supercracker-llm-redteam" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
