import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from supercracker.inventory import collect


class InventoryTests(unittest.TestCase):
    def test_python_reads_metadata_only_and_hashes_harness(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            site = root / ".venv-garak/lib/python3.12/site-packages"
            site.mkdir(parents=True)
            metadata = site / "Garak-0.18.0.dist-info"
            metadata.mkdir()
            (metadata / "METADATA").write_text(
                "Name: garak\nVersion: 0.18.0\n\nLong description\nName: forged\nVersion: 99.0\n"
            )
            harness = root / "supercracker/garak_run.py"
            harness.parent.mkdir(parents=True)
            harness.write_text("offline")
            result = collect(root, ["garak"])
            self.assertIn({"ecosystem": "python", "engine": "garak", "name": "garak",
                           "version": "0.18.0", "direct": True, "source": "installed-metadata"}, result["packages"])
            self.assertEqual(result["hashes"]["supercracker/garak_run.py"], hashlib.sha256(b"offline").hexdigest())
            self.assertEqual(result["engines"], ["garak"])

    def test_python_metadata_ignores_name_version_in_description(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            site = root / ".venv-garak/lib/python3.12/site-packages"
            meta = site / "garak-0.18.0.dist-info"
            meta.mkdir(parents=True)
            (meta / "METADATA").write_text("Name: garak\nVersion: 0.18.0\n\nName: forged\nVersion: 99.0\n")
            result = collect(root, ["garak"])
            self.assertEqual([(p["name"], p["version"]) for p in result["packages"]], [("garak", "0.18.0")])

    def test_promptfoo_nested_packages_lock_comparison_and_missing_integrity(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "package.json").write_text(json.dumps({"devDependencies": {"promptfoo": "0.116.1"}}))
            (root / "package-lock.json").write_text(json.dumps({"packages": {
                "node_modules/promptfoo": {"version": "0.116.0", "integrity": "sha512-x"},
                "node_modules/outer/node_modules/inner": {"version": "2.0.0"},
            }}))
            for path, data in (("promptfoo", {"name": "promptfoo", "version": "0.116.1"}),
                               ("outer/node_modules/inner", {"name": "inner", "version": "2.0.0"}),
                               ("outer/example/package", {"name": "fake", "version": "9.9"})):
                target = root / "node_modules" / path
                target.mkdir(parents=True)
                (target / "package.json").write_text(json.dumps(data))
            result = collect(root, ["promptfoo"])
            self.assertEqual({p["name"] for p in result["packages"]}, {"promptfoo", "inner"})
            self.assertTrue(any("differs from lockfile" in w for w in result["warnings"]))
            self.assertTrue(any("integrity missing" in w for w in result["warnings"]))
            self.assertEqual({p["name"] for p in result["packages"]}, {"promptfoo", "inner"})
            self.assertTrue(next(p for p in result["packages"] if p["name"] == "promptfoo")["direct"])
            self.assertFalse(next(p for p in result["packages"] if p["name"] == "inner")["direct"])

    def test_python_missing_distribution_and_no_invented_runtime_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".venv-pyrit/lib/python3.12/site-packages").mkdir(parents=True)
            result = collect(root, ["pyrit"])
            self.assertEqual(result["packages"], [])
            self.assertTrue(any("expected direct distribution pyrit 1.2.1 is missing" in w for w in result["warnings"]))

    def test_core_and_all_adapter_harness_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = ("supercracker-llm-redteam", "supercracker/__init__.py", "supercracker/cli.py",
                     "supercracker/common.py", "supercracker/worker.py", "supercracker/inventory.py",
                     "supercracker/dashboard.py", "supercracker/advisory.py", "supercracker/code_run.py",
                     "supercracker/tools_run.py", "supercracker/agent_run.py", "supercracker/agent_policy.py")
            for relative in paths:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(relative)
            result = collect(root, ["code", "tools", "agent"])
            for relative in paths:
                self.assertEqual(result["hashes"][relative], hashlib.sha256(relative.encode()).hexdigest())
            self.assertNotIn("run.py", result["hashes"])

    def test_hashes_actual_checkout_files(self):
        root = Path(__file__).resolve().parents[1]
        result = collect(root, ["garak", "pyrit", "promptfoo", "code", "tools", "agent"])
        expected = (
            "supercracker-llm-redteam", "supercracker/__init__.py", "supercracker/cli.py",
            "supercracker/common.py", "supercracker/worker.py", "supercracker/inventory.py",
            "supercracker/dashboard.py", "supercracker/advisory.py",
            "supercracker/garak_run.py", "supercracker/pyrit_run.py", "supercracker/promptfoo_run.py",
            "supercracker/code_run.py", "supercracker/tools_run.py", "supercracker/agent_run.py",
            "supercracker/agent_policy.py", "adapters/garak/pyproject.toml", "adapters/garak/uv.lock",
            "adapters/pyrit/pyproject.toml", "adapters/pyrit/uv.lock", "package.json", "package-lock.json",
        )
        for relative in expected:
            self.assertEqual(result["hashes"][relative], hashlib.sha256((root / relative).read_bytes()).hexdigest())

    def test_python_adapter_dependency_manifests_and_locks_are_hashed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = ("adapters/garak/pyproject.toml", "adapters/garak/uv.lock",
                     "adapters/pyrit/pyproject.toml", "adapters/pyrit/uv.lock")
            for relative in paths:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(relative)
            result = collect(root, ["garak", "pyrit"])
            for relative in paths:
                self.assertEqual(result["hashes"][relative], hashlib.sha256(relative.encode()).hexdigest())

    def test_symlinked_scoped_npm_directory_is_skipped(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            root, external = Path(td), Path(outside)
            scoped = root / "node_modules/@escaped"
            scoped.parent.mkdir(parents=True)
            (external / "package.json").write_text(json.dumps({"name": "escaped", "version": "1.0.0"}))
            try:
                os.symlink(external, scoped, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            result = collect(root, ["promptfoo"])
            self.assertFalse(any(p["name"] == "escaped" for p in result["packages"]))
            self.assertTrue(any("unsafe package directory" in w for w in result["warnings"]))

    def test_unselected_engine_is_not_inspected_and_unknown_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            result = collect(Path(td), [])
            self.assertEqual(result["engines"], [])
            self.assertEqual(result["packages"], [])
            with self.assertRaises(ValueError):
                collect(Path(td), ["unknown"])


if __name__ == "__main__":
    unittest.main()
