import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from supercracker.inventory import collect, local_docker_host, source_digest


class InventoryTests(unittest.TestCase):
    def test_local_docker_host_accepts_verified_context_and_empty_host(self):
        endpoint = f"unix://{Path.home() / '.docker/run/docker.sock'}"
        responses = [Mock(returncode=0, stdout="desktop-linux\n"),
                     Mock(returncode=0, stdout=endpoint + "\n")]
        with patch.dict(os.environ, {"DOCKER_HOST": ""}, clear=False), \
                patch("supercracker.inventory.subprocess.run", side_effect=responses) as run:
            self.assertEqual(local_docker_host(), endpoint)
        self.assertEqual(run.call_args_list[1].args[0][3], "desktop-linux")

    def test_local_docker_host_rejects_remote_and_conflicting_host(self):
        responses = [Mock(returncode=0, stdout="remote\n"),
                     Mock(returncode=0, stdout="tcp://example.invalid:2376\n")]
        with patch.dict(os.environ, {"DOCKER_HOST": ""}, clear=False), \
                patch("supercracker.inventory.subprocess.run", side_effect=responses):
            with self.assertRaisesRegex(ValueError, "local Unix"):
                local_docker_host()
        endpoint = "unix:///var/run/docker.sock"
        responses = [Mock(returncode=0, stdout="default\n"),
                     Mock(returncode=0, stdout=endpoint + "\n")]
        with patch.dict(os.environ, {"DOCKER_HOST": "unix:///tmp/other.sock"}, clear=False), \
                patch("supercracker.inventory.subprocess.run", side_effect=responses):
            with self.assertRaisesRegex(ValueError, "conflicts"):
                local_docker_host()

    def test_source_digest_is_order_independent_and_tracks_path_and_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "b").write_bytes(b"two")
            (root / "a").write_bytes(b"one")
            expected = hashlib.sha256(b"a\0one\0b\0two\0").hexdigest()
            self.assertEqual(source_digest(root, ("b", "a")), expected)
            self.assertEqual(source_digest(root, ("a", "b")), expected)
            (root / "a").write_bytes(b"changed")
            self.assertNotEqual(source_digest(root, ("a", "b")), expected)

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
            (root / "package.json").write_text(json.dumps({"devDependencies": {"promptfoo": "0.128.0"}}))
            (root / "package-lock.json").write_text(json.dumps({"packages": {
                "node_modules/promptfoo": {"version": "0.116.0", "integrity": "sha512-x"},
                "node_modules/outer/node_modules/inner": {"version": "2.0.0"},
            }}))
            for path, data in (("promptfoo", {"name": "promptfoo", "version": "0.128.0"}),
                               ("outer/node_modules/inner", {"name": "inner", "version": "2.0.0"}),
                               ("outer/example/package", {"name": "fake", "version": "9.9"})):
                target = root / "node_modules" / path
                target.mkdir(parents=True)
                (target / "package.json").write_text(json.dumps(data))
            result = collect(root, ["promptfoo"])
            self.assertEqual({p["name"] for p in result["packages"]}, {"promptfoo", "inner"})
            self.assertTrue(any("differs from lockfile" in w for w in result["warnings"]))
            self.assertTrue(any("integrity missing" in w for w in result["warnings"]))
            self.assertFalse(any("expected pinned version" in w for w in result["warnings"]))
            self.assertFalse(any("differs from expected pin" in w for w in result["warnings"]))
            self.assertEqual({p["name"] for p in result["packages"]}, {"promptfoo", "inner"})
            self.assertTrue(next(p for p in result["packages"] if p["name"] == "promptfoo")["direct"])
            self.assertFalse(next(p for p in result["packages"] if p["name"] == "inner")["direct"])

    def test_promptfoo_stale_pin_is_reported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "package.json").write_text(json.dumps({"devDependencies": {"promptfoo": "0.127.0"}}))
            result = collect(root, ["promptfoo"])
            self.assertTrue(any("expected pinned version 0.128.0, found 0.127.0" in w
                                for w in result["warnings"]))

    def test_promptfoo_matching_pin_is_not_reported_as_stale(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "package.json").write_text(json.dumps({"devDependencies": {"promptfoo": "0.128.0"}}))
            result = collect(root, ["promptfoo"])
            self.assertFalse(any("expected pinned version" in w for w in result["warnings"]))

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
                     "supercracker/evidence.py", "supercracker/assessment.py", "supercracker/comparison.py",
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
            "supercracker/evidence.py", "supercracker/assessment.py", "supercracker/comparison.py",
            "supercracker/dashboard.py", "supercracker/advisory.py",
            "supercracker/host_monitor.py", "supercracker/socket_probe.py",
            "supercracker/garak_run.py", "supercracker/pyrit_run.py", "supercracker/promptfoo_run.py",
            "supercracker/code_run.py", "supercracker/tools_run.py", "supercracker/agent_run.py",
            "supercracker/agent_policy.py",
            "adapters/garak/pyproject.toml", "adapters/garak/uv.lock",
            "Dockerfile", ".dockerignore", "scripts/build_container.py",
            "adapters/pyrit/pyproject.toml", "adapters/pyrit/uv.lock", "package.json", "package-lock.json",
        )
        for relative in expected:
            path = root / relative
            if path.is_file():
                self.assertEqual(result["hashes"][relative], hashlib.sha256(path.read_bytes()).hexdigest())
            else:
                self.assertNotIn(relative, result["hashes"])

    def test_native_only_engine_hashes_are_selected_individually(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for relative in ("supercracker/assurance.py", "supercracker/iac.py"):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(relative)
            assurance = collect(root, ["assurance"])
            self.assertIn("supercracker/assurance.py", assurance["hashes"])
            self.assertNotIn("supercracker/iac.py", assurance["hashes"])
            iac = collect(root, ["iac"])
            self.assertIn("supercracker/iac.py", iac["hashes"])
            self.assertNotIn("supercracker/assurance.py", iac["hashes"])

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
