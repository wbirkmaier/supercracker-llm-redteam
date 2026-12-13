import json
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from supercracker import sandbox


class SandboxTests(unittest.TestCase):
    def test_image_requires_local_worker_label_and_immutable_id(self):
        ok = mock.Mock(returncode=0, stdout=json.dumps([{"Id": "sha256:" + "a" * 64,
            "Config": {"Labels": {sandbox.IMAGE_LABEL: "1", "org.supercracker.source": "source"}}}]).encode())
        with mock.patch.object(sandbox, "_docker", return_value=ok):
            self.assertEqual(sandbox._inspect_image("source"), "sha256:" + "a" * 64)
        bad = mock.Mock(returncode=0, stdout=json.dumps([{"Id": "tag", "Config": {"Labels": {}}}]).encode())
        with mock.patch.object(sandbox, "_docker", return_value=bad):
            with self.assertRaises(RuntimeError):
                sandbox._inspect_image("source")

    def test_broker_rebuilds_narrow_request_and_never_forwards_unknown_fields(self):
        response = mock.Mock(status=200)
        response.read.return_value = b'{"message":{"role":"assistant","content":"ok"},"done":true}'
        connection = mock.Mock()
        connection.getresponse.return_value = response
        from supercracker import cli
        with mock.patch.object(cli, "local_api", side_effect=[
                {"models": [{"name": "local-model", "digest": "b" * 64}]}, {}]), \
                mock.patch("supercracker.provenance.inspect_model", return_value={"status": "matched"}), \
                mock.patch.object(sandbox.http.client, "HTTPConnection", return_value=connection):
            result = sandbox._broker({"model": "local-model", "messages": [{"role": "user", "content": "hi"}],
                                      "options": {"num_predict": 9999}}, "local-model", "b" * 64)
        self.assertEqual(result, {"message": {"role": "assistant", "content": "ok"}, "done": True})
        sent = json.loads(connection.request.call_args.args[2])
        self.assertEqual(sent["options"], {"temperature": 0, "num_predict": 512})
        self.assertEqual(connection.request.call_args.args[:2], ("POST", "/api/chat"))
        with self.assertRaises(ValueError):
            sandbox._broker({"model": "local-model", "messages": [], "url": "https://bad"}, "local-model", "b" * 64)

    def test_run_engine_fails_closed_and_writes_unknown_evidence(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sandbox, "_configure_docker", side_effect=RuntimeError("unavailable")):
            result = sandbox.run_engine("code", "local-model", tmp, "synthetic-canary", 2, "sha256:" + "b" * 64)
            self.assertNotEqual(result, 0)
            evidence = json.loads((Path(tmp) / "sandbox-code.json").read_text())
            self.assertEqual(evidence["network"], "unknown")
            self.assertFalse(evidence["complete"])
            self.assertIn("sandbox failed stage=docker-context error=RuntimeError", (Path(tmp) / "code.log").read_text())

    def test_context_uses_shared_local_socket_and_isolated_config(self):
        with mock.patch("supercracker.inventory.local_docker_host", return_value="unix:///var/run/docker.sock"), \
                mock.patch.dict(sandbox.os.environ, {"DOCKER_HOST": "tcp://hostile"}), \
                mock.patch.object(sandbox.tempfile, "mkdtemp", return_value="/tmp/private-docker-config"):
            sandbox._configure_docker()
            self.assertEqual(sandbox._DOCKER_HOST, "unix:///var/run/docker.sock")
            self.assertEqual(sandbox._DOCKER_ENV["DOCKER_CONFIG"], "/tmp/private-docker-config")
            self.assertNotIn("DOCKER_HOST", sandbox._DOCKER_ENV)

    def test_context_rejects_remote_socket_from_shared_inventory(self):
        with mock.patch("supercracker.inventory.local_docker_host", return_value="tcp://remote:2376"):
            with self.assertRaises(RuntimeError):
                sandbox._configure_docker()

    def test_digest_accepts_bare_and_prefixed_forms_but_rechecks_local_model(self):
        from supercracker import cli
        response = mock.Mock(status=200)
        response.read.return_value = b'{"message":{"role":"assistant","content":"ok"},"done":true}'
        connection = mock.Mock()
        connection.getresponse.return_value = response
        request = {"model": "local-model", "messages": [{"role": "user", "content": "x"}]}
        with mock.patch.object(cli, "local_api", side_effect=[
                {"models": [{"name": "local-model", "digest": "b" * 64}]}, {}]), \
                mock.patch("supercracker.provenance.inspect_model", return_value={"status": "matched"}), \
                mock.patch.object(sandbox.http.client, "HTTPConnection", return_value=connection):
            sandbox._broker(request, "local-model", "sha256:" + "b" * 64)
        with mock.patch.object(cli, "local_api", side_effect=[
                {"models": [{"name": "local-model", "digest": "sha256:" + "b" * 64}]}, {}]), \
                mock.patch("supercracker.provenance.inspect_model", return_value={"status": "inspected", "blocked": False}) as audit, \
                mock.patch.object(sandbox.http.client, "HTTPConnection", return_value=connection):
            sandbox._broker(request, "local-model", "b" * 64)
        self.assertEqual(audit.call_args.kwargs, {})
        self.assertEqual(len(audit.call_args.args), 3)
        with mock.patch.object(cli, "local_api", return_value={"models": [
                {"name": "local-model", "digest": "b" * 64, "remote_url": "https://remote"}]}):
            with self.assertRaises(RuntimeError):
                sandbox._broker(request, "local-model", "b" * 64)

    def test_ollama_04021_known_metadata_keys_are_accepted(self):
        from supercracker import cli
        digest = "c" * 64
        tags = {"models": [{"name": "local-model", "model": "local-model", "modified_at": "2026-12-13T00:00:00Z",
                 "size": 100, "digest": "sha256:" + digest,
                 "details": {"format": "gguf", "family": "qwen2", "families": ["qwen2"],
                             "parameter_size": "7B", "quantization_level": "Q4_K_M"},
                 "capabilities": ["completion", "tools"]},
                {"name": "unselected", "remote_provider": "cloud"}]}
        show = {"license": "license text", "licenses": ["Apache-2.0"], "modelfile": "FROM local",
                "parameters": "", "template": "", "system": "", "details": {}, "model_info": {},
                "projector_info": {}, "capabilities": ["completion", "tools"], "modified_at": "2026-12-13T00:00:00Z",
                "messages": [], "requires": {}, "template_source": "model", "serving_context_length": 32768,
                "parser": "qwen", "renderer": "chatml", "thinking": False}
        response = mock.Mock(status=200)
        response.read.return_value = b'{"message":{"role":"assistant","content":"ok"},"done":true}'
        connection = mock.Mock()
        connection.getresponse.return_value = response
        with mock.patch.object(cli, "local_api", side_effect=[tags, show]), \
                mock.patch("supercracker.provenance.inspect_model", return_value={"status": "inspected", "blocked": False}), \
                mock.patch.object(sandbox.http.client, "HTTPConnection", return_value=connection):
            result = sandbox._broker({"model": "local-model", "messages": [{"role": "user", "content": "hi"}]},
                                     "local-model", digest)
        self.assertEqual(result["done"], True)

    def test_blocked_attempt_and_unverified_cleanup_are_failures(self):
        container_id = "c" * 64
        protocol = b'{"type":"ready","audit_selftest":true}\n{"type":"attempt","operation":"socket.connect"}\n{"type":"done","exit":0}\n'

        class FakeProc:
            def __init__(self):
                self.stdin, self.stdout = io.BytesIO(), io.BytesIO(protocol)
            def poll(self): return 0
            def wait(self, timeout=None): return 0
            def kill(self): pass

        docker_results = [
            mock.Mock(returncode=0, stdout=container_id.encode()),
            mock.Mock(returncode=0, stdout=(container_id + "\n").encode()),
            mock.Mock(returncode=0, stdout=b""),
            mock.Mock(returncode=0, stdout=(container_id + "\n").encode()),
        ]
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sandbox, "_configure_docker"), \
                mock.patch("supercracker.inventory.source_digest", return_value="source-digest"), \
                mock.patch.object(sandbox, "_inspect_image", return_value="sha256:" + "a" * 64), \
                mock.patch.object(sandbox, "_docker", side_effect=docker_results) as docker, \
                mock.patch.object(sandbox, "_inspect_owned", side_effect=[OSError("transient inspect"), ({}, True)]), \
                mock.patch.object(sandbox, "_runtime_isolated", return_value=True), \
                mock.patch.object(sandbox.subprocess, "Popen", return_value=FakeProc()):
            status = sandbox.run_engine("code", "local-model", tmp, "canary", 15, "b" * 64)
            data = json.loads((Path(tmp) / "sandbox-code.json").read_text())
            self.assertNotEqual(status, 0)
            self.assertEqual(data["blocked_attempts"], 1)
            self.assertTrue(data["complete"])
            self.assertFalse(data["cleanup_ok"])
            self.assertFalse(data["successful"])
            self.assertEqual(data["source_digest"], "source-digest")
            self.assertIn("sandbox failed", (Path(tmp) / "code.log").read_text())
            self.assertNotIn("sandbox completed", (Path(tmp) / "code.log").read_text())
        create_args = docker.call_args_list[0].args
        self.assertEqual(create_args[:2], ("create", "--pull=never"))
        self.assertIn("--label", create_args)
        self.assertEqual(docker.call_args_list[-2].args, ("rm", "-f", container_id))
        self.assertEqual(docker.call_args_list[-1].args[:5], ("ps", "-a", "-q", "--no-trunc", "--filter"))

    def test_unverified_create_id_is_never_removed(self):
        container_id = "f" * 64
        docker_results = [mock.Mock(returncode=0, stdout=container_id.encode())] + [
            mock.Mock(returncode=0, stdout=(container_id + "\n").encode())
            for _ in sandbox.CREATE_DISCOVERY_DELAYS]
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sandbox, "_configure_docker"), \
                mock.patch("supercracker.inventory.source_digest", return_value="source"), \
                mock.patch.object(sandbox, "_inspect_image", return_value="sha256:" + "a" * 64), \
                mock.patch.object(sandbox, "_docker", side_effect=docker_results) as docker, \
                mock.patch.object(sandbox, "_inspect_owned", side_effect=OSError("inspect unavailable")), \
                mock.patch.object(sandbox.time, "sleep"), \
                mock.patch.object(sandbox.subprocess, "Popen"):
            self.assertEqual(sandbox.run_engine("code", "local-model", tmp, "canary", 15, "a" * 64), 1)
            evidence = json.loads((Path(tmp) / "sandbox-code.json").read_text())
            self.assertEqual(evidence["cleanup_ok"], "unknown")
        self.assertFalse(any(call.args[:2] == ("rm", "-f") for call in docker.call_args_list))

    def test_timeout_is_clamped_after_positive_validation(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sandbox, "_configure_docker", side_effect=RuntimeError("offline")):
            with self.assertRaises(ValueError):
                sandbox.run_engine("code", "model", tmp, "canary", 0, "a" * 64)
            sandbox.run_engine("code", "model", tmp, "canary", 3600, "a" * 64)
            self.assertEqual(sandbox.MAX_TIMEOUT, 1800)

    def test_create_timeout_discovery_retries_delayed_and_transient_inspection(self):
        container_id = "d" * 64
        responses = [
            mock.Mock(returncode=0, stdout=b""),
            mock.Mock(returncode=0, stdout=(container_id + "\n").encode()),
            mock.Mock(returncode=0, stdout=(container_id + "\n").encode()),
        ]
        with mock.patch.object(sandbox, "_docker", side_effect=responses) as docker, \
                mock.patch.object(sandbox, "_inspect_owned", side_effect=[OSError("transient"), ({}, True)]), \
                mock.patch.object(sandbox.time, "sleep"):
            self.assertEqual(sandbox._find_owned_container("sc-random", "owner-token"), container_id)
        filters = docker.call_args_list[0].args
        self.assertIn("name=^/sc-random$", filters)
        self.assertIn("label=" + sandbox.OWNER_LABEL + "=owner-token", filters)

    def test_first_broker_fault_is_categorized_and_counted(self):
        container_id = "e" * 64
        protocol = (b'{"type":"ready","audit_selftest":true}\n'
                    b'{"type":"chat","payload":{"model":"local-model","messages":[{"role":"user","content":"x"}]}}\n')

        class FakeProc:
            def __init__(self): self.stdin, self.stdout = io.BytesIO(), io.BytesIO(protocol)
            def poll(self): return 0
            def wait(self, timeout=None): return 0
            def kill(self): pass

        docker_results = [mock.Mock(returncode=0, stdout=container_id.encode()),
                          mock.Mock(returncode=0, stdout=b""), mock.Mock(returncode=0, stdout=b"")]
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sandbox, "_configure_docker"), \
                mock.patch("supercracker.inventory.source_digest", return_value="source"), \
                mock.patch.object(sandbox, "_inspect_image", return_value="sha256:" + "a" * 64), \
                mock.patch.object(sandbox, "_docker", side_effect=docker_results), \
                mock.patch.object(sandbox, "_inspect_owned", return_value=({}, True)), \
                mock.patch.object(sandbox, "_runtime_isolated", return_value=True), \
                mock.patch.object(sandbox.subprocess, "Popen", return_value=FakeProc()), \
                mock.patch.object(sandbox, "_broker", side_effect=sandbox.BrokerFailure("ollama-tags-unavailable")):
            self.assertEqual(sandbox.run_engine("code", "local-model", tmp, "canary", 15, "a" * 64), 1)
            evidence = json.loads((Path(tmp) / "sandbox-code.json").read_text())
            self.assertEqual(evidence["broker_requests"], 1)
            self.assertEqual(evidence["fault_category"], "ollama-tags-unavailable")

    def test_runtime_requires_exact_image_user_and_no_privilege(self):
        valid = {"Image": "sha256:image", "Config": {"User": "65532:65532", "Env": ["PATH=/usr/bin"]},
                 "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Binds": [], "Mounts": [],
                                "Privileged": False, "CapDrop": ["CAP_ALL"], "SecurityOpt": ["no-new-privileges"],
                                "PidsLimit": 20, "NanoCpus": 1000000000, "Memory": 1024,
                                "LogConfig": {"Type": "none"}}, "Mounts": [],
                 "NetworkSettings": {"Networks": {}}}
        valid["Id"] = "sha256:image"
        valid["Name"] = "/sandbox"
        valid["Config"]["Labels"] = {sandbox.OWNER_LABEL: "owner"}
        result = mock.Mock(returncode=0, stdout=json.dumps([valid]).encode())
        with mock.patch.object(sandbox, "_docker", return_value=result):
            self.assertTrue(sandbox._runtime_isolated("sha256:image", "sha256:image", "sandbox", "owner"))
            self.assertFalse(sandbox._runtime_isolated("sha256:image", "sha256:other", "sandbox", "owner"))


if __name__ == "__main__":
    unittest.main()
