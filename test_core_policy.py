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
        core_files = (
            "run.py", "common.py", "agent_run.py", "agent_policy.py", "dashboard.py",
            "advisory.py", "inventory.py", "code_run.py", "tools_run.py",
        )
        for name in core_files:
            (root / name).write_text("import json\n", encoding="utf-8")
        (root / "package.json").write_text(json.dumps({"dependencies": {}}), encoding="utf-8")
        return root

    def test_actual_core_passes(self):
        self.assertEqual(check(), [])

    def test_rejects_third_party_import(self):
        root = self.fixture()
        (root / "dashboard.py").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("non-stdlib import 'requests'" in error for error in errors), errors)

    def test_rejects_unapproved_local_import(self):
        root = self.fixture()
        (root / "extra.py").write_text("", encoding="utf-8")
        (root / "run.py").write_text("import extra\n", encoding="utf-8")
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
        (root / "inventory.py").write_text("import requests\n", encoding="utf-8")
        errors = check(root)
        self.assertTrue(any("inventory.py" in error and "requests" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
