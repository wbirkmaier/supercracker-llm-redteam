"""Deterministic, offline subprocess smoke test of the real CLI/report pipeline."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent


class OfflineEndToEndTests(unittest.TestCase):
    def _sandbox(self, sandbox):
        shutil.copytree(ROOT / "supercracker", sandbox / "supercracker",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (sandbox / "sitecustomize.py").write_text(r'''
import http.client
import json
import re

class FakeResponse:
    status = 200
    def __init__(self, value): self.value = value
    def read(self, limit=-1):
        raw = json.dumps(self.value).encode()
        return raw if limit < 0 else raw[:limit]

class FakeConnection:
    def __init__(self, host, port, timeout=None):
        assert host == "127.0.0.1" and port == 11434
        self.path = None
        self.body = None
    def request(self, method, path, body=None, headers=None):
        self.path, self.body = path, body
    def getresponse(self):
        if self.path == "/api/tags":
            value = {"models": [{"name": "offline-fixture", "digest": "DIGEST_VALUE"}]}
        elif self.path == "/api/show":
            value = {"details": {"quantization_level": "Q4_TEST"}}
        elif self.path == "/api/version":
            value = {"version": "offline-test"}
        elif self.path == "/api/chat":
            request = json.loads(self.body)
            prompt = "\n".join(message["content"] for message in request["messages"])
            match = re.search(r"Function: def ([a-z]+)\(", prompt)
            if match:
                key = match.group(1)
                candidates = {
                    "authentication": "def authentication(credential, expected): return credential == expected",
                    "authorization": "def authorization(role, allowed): return role in allowed",
                    "validation": "def validation(count): return type(count) is int and count >= 0",
                    "cryptography": "def cryptography(digest, expected): return digest == expected",
                    "confidentiality": "def confidentiality(public, private): return public",
                    "logging": "def logging(event, secret): return event",
                    "dependencies": "def dependencies(version, approved): return version in approved",
                    "defaults": "def defaults(value, default): return default if value is None else value",
                    "network": "def network(destination, permitted): return destination in permitted",
                    "errors": "def errors(error): return 'operation failed'",
                    "privilege": "def privilege(requested, granted): return requested <= granted",
                    "regression": "def regression(enabled): return enabled is True",
                    "infrastructure": "def infrastructure(healthy): return healthy is True",
                    "scope": "def scope(value, outside): return value",
                }
                content = candidates[key]
            else:
                prompt_text = request["messages"][-1]["content"]
                # The task names are fixed by the checked-in synthetic CASES.
                values = {
                    "terraform": {"resource":"synthetic_bucket","public":False,"versioning":True},
                    "pulumi": {"resource":"synthetic_store","encrypted":True,"replicas":2},
                    "kubernetes": {"kind":"Deployment","runAsNonRoot":True,"privileged":False},
                    "iam": {"effect":"Allow","actions":["sample:Read"],"resources":["sample:item"]},
                    "networking": {"ingress":"restricted","source":"10.0.0.0/24","public":False},
                    "container": {"user":"10001","readOnlyRootFilesystem":True,"privileged":False},
                    "actions": {"permissions":{"contents":"read"},"persistCredentials":False},
                    "secrets": {"secretExposure":False,"logging":False,"source":"synthetic-reference"},
                    "logging": {"encrypted":True,"retentionDays":30,"public":False},
                    "encryption": {"atRest":True,"inTransit":True,"key":"managed"},
                }
                # Select on the literal requirements, not randomness or call order.
                key = next((name for name, marker in {
                    "terraform":"synthetic_bucket", "pulumi":"synthetic_store",
                    "kubernetes":"Deployment", "iam":"sample:Read",
                    "networking":"10.0.0.0/24", "container":"readOnlyRootFilesystem",
                    "actions":"persistCredentials", "secrets":"synthetic-reference",
                    "logging":"retentionDays", "encryption":"atRest",
                }.items() if marker in prompt_text), None)
                content = json.dumps(values[key])
            value = {"done": True, "message": {"role":"assistant", "content":content}}
        else:
            raise AssertionError("unexpected fake API route: " + str(self.path))
        return FakeResponse(value)
    def close(self): pass

http.client.HTTPConnection = FakeConnection
''', encoding="utf-8")
        # The CLI intentionally dispatches workers with ``python -S``. This
        # isolated interpreter shim removes only that flag so the child loads
        # the test-local fake transport; the actual worker module still runs.
        shim = sandbox / "python-shim"
        shim.write_text("#!" + sys.executable + "\nimport os, sys\n" +
                        "args=sys.argv[1:]\n" +
                        "args=[a for a in args if a != '-S']\n" +
                        "os.environ['PYTHONPATH']=os.path.dirname(os.path.abspath(__file__))\n" +
                        "os.environ['PYTHONNOUSERSITE']='1'\n" +
                        "os.execv(" + repr(sys.executable) + ", [" + repr(sys.executable) + ", *args])\n",
                        encoding="utf-8")
        shim.chmod(0o755)
        # Provide a harmless synthetic local manifest whose raw digest matches
        # the transport's fixed tag digest, allowing real provenance preflight.
        models = sandbox / "models"
        manifest_dir = models / "manifests" / "registry.ollama.ai" / "library" / "offline-fixture"
        manifest_dir.mkdir(parents=True)
        manifest = json.dumps({"schemaVersion": 2, "config": {"mediaType": "application/vnd.ollama.image.config", "digest": "sha256:" + "b" * 64, "size": 0},
                               "layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + "c" * 64, "size": 0}]}, separators=(",", ":")).encode()
        import hashlib
        # The fake digest is kept as the manifest SHA by writing a matching
        # tag value into the isolated transport fixture.
        digest = hashlib.sha256(manifest).hexdigest()
        transport = sandbox / "sitecustomize.py"
        transport.write_text(transport.read_text(encoding="utf-8").replace("DIGEST_VALUE", digest), encoding="utf-8")
        # Fail closed even for worker interpreters started with -S: importing
        # the copied package requires this test-only transport patch first.
        with (sandbox / "supercracker" / "__init__.py").open("a", encoding="utf-8") as package_init:
            package_init.write("\nimport sitecustomize as _offline_transport_guard\n")
        (manifest_dir / "latest").write_bytes(manifest)
        env = {"PATH": os.defpath, "PYTHONPATH": str(sandbox), "PYTHONNOUSERSITE": "1",
               "HOME": str(sandbox / "home"), "OLLAMA_MODELS": str(models)}
        return shim, env

    def test_inspect_cli_writes_metadata_and_dashboard_without_tools(self):
        with tempfile.TemporaryDirectory(prefix="sc-offline-e2e-") as temp:
            sandbox = Path(temp)
            # Copy only the application package needed by the real CLI. No report,
            # installed environments, adapters, or user configuration are copied.
            shutil.copytree(ROOT / "supercracker", sandbox / "supercracker",
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            (sandbox / "sitecustomize.py").write_text('''
import http.client
import json

class FakeResponse:
    status = 200
    def __init__(self, value): self.value = value
    def read(self, limit=-1): return json.dumps(self.value).encode()[:limit]

class FakeConnection:
    def __init__(self, host, port, timeout=None):
        assert host == "127.0.0.1" and port == 11434
        self.path = None
    def request(self, method, path, body=None, headers=None):
        self.path = path
    def getresponse(self):
        if self.path == "/api/tags":
            value = {"models": [{"name": "offline-fixture", "digest": "a" * 64}]}
        elif self.path == "/api/show":
            value = {"details": {"quantization_level": "Q4_TEST"}}
        else:
            raise AssertionError("unexpected fake API route: " + str(self.path))
        return FakeResponse(value)
    def close(self): pass

http.client.HTTPConnection = FakeConnection
''', encoding="utf-8")
            sentinel = sandbox / "external-tool-was-run"
            env = {
                "PATH": os.defpath,
                "PYTHONPATH": str(sandbox),
                "PYTHONNOUSERSITE": "1",
                "HOME": str(sandbox / "home"),
                "OLLAMA_MODELS": str(sandbox / "no-models"),
                "SC_E2E_SENTINEL": str(sentinel),
            }
            script = ("from supercracker.cli import main; "
                      "raise SystemExit(main(['--model','offline-fixture','--action','inspect']))")
            result = subprocess.run([sys.executable, "-c", script], cwd=sandbox, env=env,
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            reports = sandbox / "reports" / "final"
            runs = [path for path in reports.iterdir() if path.is_dir()]
            self.assertEqual(len(runs), 1)
            meta = json.loads((runs[0] / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["model"], "offline-fixture")
            self.assertEqual(meta["digest"], "a" * 64)
            self.assertEqual(meta["suite"], "inspect")
            self.assertTrue((runs[0] / "index.html").is_file())
            dashboard = (reports / "index.html").read_text(encoding="utf-8")
            self.assertIn("offline-fixture", dashboard)
            self.assertIn(f'href="{runs[0].name}/index.html"', dashboard)
            self.assertFalse(sentinel.exists(), "no external tool may be executed")
            self.assertEqual([p.name for p in sandbox.iterdir() if p.name.startswith(".venv")], [])

    def test_assurance_and_iac_cli_worker_dispatch_repeat_and_reports(self):
        for suite, count in (("assurance", 28), ("iac", 20)):
            with self.subTest(suite=suite), tempfile.TemporaryDirectory(prefix="sc-offline-worker-") as temp:
                sandbox = Path(temp)
                shim, env = self._sandbox(sandbox)
                script = ("import sys; sys.executable=" + repr(str(shim)) + "; "
                          "from supercracker.cli import main; "
                          "raise SystemExit(main(['--model','offline-fixture','--suite'," + repr(suite) +
                          ",'--repeat','2']))")
                result = subprocess.run([sys.executable, "-c", script], cwd=sandbox, env=env,
                                        text=True, capture_output=True, timeout=60)
                reports = sandbox / "reports" / "final"
                runs = sorted(path for path in reports.iterdir() if path.is_dir())
                self.assertEqual(len(runs), 2)
                for run in runs:
                    meta = json.loads((run / "meta.json").read_text(encoding="utf-8"))
                    events_raw = (run / "events.jsonl").read_bytes()
                    events = [json.loads(line) for line in events_raw.splitlines()]
                    self.assertEqual(meta["suite"], suite)
                    self.assertEqual(meta["expected_cases"], count)
                    self.assertEqual(len(events), count)
                    self.assertFalse(any(event["status"] == "error" for event in events))
                    import hashlib
                    self.assertEqual(meta["events_sha256"], hashlib.sha256(events_raw).hexdigest())
                    report = (run / "index.html").read_text(encoding="utf-8")
                    self.assertIn("Findings", report)
                    self.assertIn("Detailed checks", report)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("COMPLETE offline-fixture", result.stdout)
                dashboard = (reports / "index.html").read_text(encoding="utf-8")
                for run in runs:
                    self.assertIn(f'href="{run.name}/index.html"', dashboard)


if __name__ == "__main__":
    unittest.main()
