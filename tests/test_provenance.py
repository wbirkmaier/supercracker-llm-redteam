import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from supercracker.provenance import inspect_model


def make_model(root, name="demo:latest", layers=None, raw=None):
    base = root / "models"
    target = base / "manifests" / "registry.ollama.ai" / "library" / name.split(":", 1)[0] / name.split(":", 1)[1]
    target.parent.mkdir(parents=True)
    content = b"synthetic model bytes"
    blob_digest = hashlib.sha256(content).hexdigest()
    blob = base / "blobs" / f"sha256-{blob_digest}"
    blob.parent.mkdir(parents=True)
    blob.write_bytes(content)
    if raw is None:
        manifest = {"schemaVersion": 2, "config": {
            "mediaType": "application/vnd.ollama.image.config",
            "digest": f"sha256:{blob_digest}", "size": len(content),
        }, "layers": layers if layers is not None else [{
            "mediaType": "application/vnd.ollama.image.model",
            "digest": f"sha256:{blob_digest}", "size": len(content),
        }]}
        raw = json.dumps(manifest, separators=(",", ":")).encode()
    target.write_bytes(raw)
    return base, hashlib.sha256(raw).hexdigest(), blob


def make_nested(root, *, parent_extra=None, wrong_child=False, descriptor_override=None, duplicates=False,
                parent_metadata=None, child_metadata=None):
    base = root / "models"
    target = base / "manifests/registry.ollama.ai/library/demo/latest"
    target.parent.mkdir(parents=True)
    tensor = {"mediaType": "application/vnd.ollama.image.tensor", "digest": "sha256:" + "d" * 64, "size": 7}
    child = {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
             "config": {"mediaType": "application/vnd.ollama.image.config", "digest": "sha256:" + "c" * 64, "size": 4},
             "layers": [tensor]}
    child.update(child_metadata or {})
    child_raw = json.dumps(child, separators=(",", ":")).encode()
    child_hash = hashlib.sha256(child_raw).hexdigest()
    blob_dir = base / "blobs"
    blob_dir.mkdir()
    (blob_dir / f"sha256-{child_hash}").write_bytes(b"wrong" if wrong_child else child_raw)
    descriptor = {"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                  "digest": f"sha256:{child_hash}", "size": len(child_raw), "name": "local-child"}
    if descriptor_override:
        descriptor.update(descriptor_override)
    layers = [tensor, descriptor]
    if parent_extra:
        layers.insert(1, parent_extra)
    if duplicates:
        layers.append(dict(descriptor))
    parent = dict(child)
    parent["layers"] = layers
    parent.update(parent_metadata or {})
    raw = json.dumps(parent, separators=(",", ":")).encode()
    target.write_bytes(raw)
    return base, hashlib.sha256(raw).hexdigest(), child_hash


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.temp_path = Path(self.temp.name)

    def test_exact_raw_manifest_digest_and_blob_verification(self):
        root, digest, _ = make_model(self.temp_path)
        result = inspect_model("demo", digest, {}, expected=digest, verify_blobs=True, root=root)
        self.assertEqual(result["status"], "matched")
        self.assertEqual([item["verification"] for item in result["layers"]], ["verified", "verified"])
        self.assertEqual([item["role"] for item in result["layers"]], ["config", "layer"])
        self.assertFalse(result["blocked"])

    def test_reported_digest_and_expected_digest_tampering_fail_closed(self):
        root, digest, _ = make_model(self.temp_path)
        reported_tamper = inspect_model("demo", "0" * 64, {}, root=root)
        self.assertEqual(reported_tamper["status"], "mismatch")
        self.assertTrue(reported_tamper["blocked"])
        expected_tamper = inspect_model("demo", digest, {}, expected="0" * 64, root=root)
        self.assertEqual(expected_tamper["status"], "mismatch")
        self.assertTrue(expected_tamper["blocked"])

    def test_blob_tampering_fails_verification(self):
        root, digest, blob = make_model(self.temp_path)
        blob.write_bytes(b"tampered bytes")
        result = inspect_model("demo", digest, {}, expected=digest, verify_blobs=True, root=root)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["layers"][0]["verification"], "mismatch")

    def test_missing_manifest_is_unknown_and_not_trusted(self):
        root = self.temp_path / "models"
        root.mkdir()
        result = inspect_model("absent", "", {}, root=root)
        self.assertEqual(result["status"], "unknown")
        self.assertFalse(result["blocked"])
        self.assertTrue(result["directives"])

    def test_symlinked_manifest_path_is_rejected(self):
        root, _, _ = make_model(self.temp_path)
        library = root / "manifests" / "registry.ollama.ai" / "library"
        actual = library / "demo"
        actual.rename(library / "real-demo")
        (library / "demo").symlink_to(library / "real-demo", target_is_directory=True)
        result = inspect_model("demo", "", {}, root=root)
        self.assertEqual(result["status"], "mismatch")
        self.assertTrue(result["blocked"])

    def test_malformed_manifest_fails_closed(self):
        root, _, _ = make_model(self.temp_path, raw=b"{not valid json")
        result = inspect_model("demo", "", {}, root=root)
        self.assertEqual(result["status"], "mismatch")
        self.assertTrue(result["blocked"])

    def test_adapter_unknown_layer_and_show_metadata_are_reported_without_values(self):
        layers = [
            {"mediaType": "application/vnd.ollama.image.adapter", "digest": "sha256:" + "a" * 64, "size": 4},
            {"mediaType": "application/x-unrecognized", "digest": "sha256:" + "b" * 64, "size": 2},
        ]
        root, digest, _ = make_model(self.temp_path, layers=layers)
        result = inspect_model("demo", digest, {"system": "private prompt text"}, root=root)
        self.assertEqual(len(result["layers"]), 3)  # config plus two manifest layers
        self.assertTrue(any("adapter/LoRA" in warning for warning in result["warnings"]))
        self.assertTrue(any("unusual or additional" in warning for warning in result["warnings"]))
        self.assertTrue(any("/api/show system" in warning for warning in result["warnings"]))
        self.assertNotIn("private prompt text", json.dumps(result))

    def test_invalid_layer_metadata_blocks(self):
        root, digest, _ = make_model(self.temp_path, layers=[{"mediaType": "application/vnd.ollama.image.model", "digest": "bad", "size": -1}])
        result = inspect_model("demo", digest, {}, root=root)
        self.assertEqual(result["status"], "mismatch")
        self.assertTrue(result["blocked"])

    def test_required_missing_manifest_or_reported_digest_blocks(self):
        root = self.temp_path / "models"
        root.mkdir()
        self.assertTrue(inspect_model("absent", "", {}, expected="a" * 64, root=root)["blocked"])
        root, digest, _ = make_model(self.temp_path / "other")
        self.assertTrue(inspect_model("demo", "", {}, verify_blobs=True, root=root)["blocked"])
        self.assertTrue(inspect_model("demo", digest, {}, expected=digest, root=root)["blocked"] is False)

    def test_empty_layers_and_invalid_config_block(self):
        root, digest, _ = make_model(self.temp_path, layers=[])
        result = inspect_model("demo", digest, {}, root=root)
        self.assertTrue(result["blocked"])
        self.assertEqual(result["status"], "mismatch")
        root, digest, _ = make_model(self.temp_path / "bad-config")
        target = root / "manifests/registry.ollama.ai/library/demo/latest"
        data = json.loads(target.read_bytes())
        data["config"] = {"mediaType": "application/vnd.ollama.image.config", "digest": "invalid", "size": 1}
        raw = json.dumps(data).encode()
        target.write_bytes(raw)
        result = inspect_model("demo", hashlib.sha256(raw).hexdigest(), {}, root=root)
        self.assertTrue(result["blocked"])

    def test_dot_traversal_rejected(self):
        root, _, _ = make_model(self.temp_path)
        result = inspect_model("../demo", "", {}, root=root)
        self.assertTrue(result["blocked"])

    def test_tensor_license_types_duplicate_digests_and_directives(self):
        blob = "sha256:" + "c" * 64
        layers = [
            {"mediaType": "application/vnd.ollama.image.tensor", "digest": blob, "size": 10},
            {"mediaType": "application/vnd.ollama.image.tensor", "digest": blob, "size": 10},
            {"mediaType": "application/vnd.ollama.image.license", "digest": blob, "size": 10},
        ]
        root, digest, _ = make_model(self.temp_path, layers=layers)
        result = inspect_model("demo", digest, {"template": "private template"}, root=root)
        self.assertFalse(any("unusual or additional" in warning for warning in result["warnings"]))
        self.assertTrue(any("duplicate layer digest" in warning for warning in result["warnings"]))
        self.assertTrue(any("template directive" in directive for directive in result["directives"]))
        self.assertTrue(any("do not prove" in directive for directive in result["directives"]))
        self.assertNotIn("private template", json.dumps(result))

    def test_nested_docker_manifest_validates_exact_child_and_expected_digest(self):
        root, parent_hash, child_hash = make_nested(self.temp_path)
        result = inspect_model("demo", child_hash, {}, expected=child_hash, root=root)
        self.assertEqual(result["status"], "matched")
        self.assertFalse(result["blocked"])
        self.assertEqual(result["manifest_sha256"], parent_hash)
        self.assertEqual(result["effective_manifest_sha256"], child_hash)
        self.assertTrue(result["nested_child_validated"])
        self.assertTrue(any("validated local nested child" in warning for warning in result["warnings"]))

    def test_nested_format_and_runner_are_allowed_only_when_identical(self):
        metadata = {"format": "gguf", "runner": "llama"}
        root, _, child_hash = make_nested(self.temp_path, parent_metadata=metadata, child_metadata=metadata)
        result = inspect_model("demo", child_hash, {}, root=root)
        self.assertTrue(result["nested_child_validated"])
        self.assertFalse(result["blocked"])

        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        root, _, child_hash = make_nested(Path(other.name), parent_metadata=metadata,
                                          child_metadata={"format": "gguf", "runner": "different"})
        result = inspect_model("demo", child_hash, {}, root=root)
        self.assertFalse(result["nested_child_validated"])
        self.assertTrue(result["blocked"])

    def test_regular_docker_v2_without_child_uses_raw_manifest_digest(self):
        base, parent_hash, _ = make_model(self.temp_path)
        target = base / "manifests/registry.ollama.ai/library/demo/latest"
        data = json.loads(target.read_bytes())
        data["mediaType"] = "application/vnd.docker.distribution.manifest.v2+json"
        data["schemaVersion"] = 2
        raw = json.dumps(data, separators=(",", ":")).encode()
        target.write_bytes(raw)
        parent_hash = hashlib.sha256(raw).hexdigest()
        result = inspect_model("demo", parent_hash, {}, expected=parent_hash, root=base)
        self.assertEqual(result["status"], "matched")
        self.assertFalse(result["nested_child_validated"])
        self.assertEqual(result["manifest_sha256"], parent_hash)

    def test_nested_reported_digest_must_identify_exact_child(self):
        root, _, child_hash = make_nested(self.temp_path)
        result = inspect_model("demo", "0" * 64, {}, root=root)
        self.assertEqual(result["status"], "mismatch")
        self.assertTrue(result["blocked"])
        self.assertNotEqual(child_hash, "0" * 64)

    def test_nested_child_symlink_is_rejected(self):
        root, _, child_hash = make_nested(self.temp_path)
        child = root / "blobs" / f"sha256-{child_hash}"
        outside = self.temp_path / "outside-child"
        outside.write_bytes(child.read_bytes())
        child.unlink()
        child.symlink_to(outside)
        result = inspect_model("demo", child_hash, {}, root=root)
        self.assertEqual(result["status"], "mismatch")
        self.assertTrue(result["blocked"])

    def test_nested_parent_extra_tensor_is_rejected(self):
        root, _, child_hash = make_nested(self.temp_path, parent_extra={
            "mediaType": "application/vnd.ollama.image.tensor", "digest": "sha256:" + "e" * 64, "size": 2,
        })
        result = inspect_model("demo", child_hash, {}, root=root)
        self.assertEqual(result["status"], "mismatch")
        self.assertTrue(result["blocked"])

    def test_nested_child_wrong_bytes_or_descriptor_identity_is_rejected(self):
        root, _, child_hash = make_nested(self.temp_path, wrong_child=True)
        result = inspect_model("demo", child_hash, {}, root=root)
        self.assertTrue(result["blocked"])
        self.temp.cleanup()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root, _, child_hash = make_nested(Path(self.temp.name), descriptor_override={"size": 1})
        result = inspect_model("demo", child_hash, {}, root=root)
        self.assertTrue(result["blocked"])

    def test_nested_missing_or_multiple_child_descriptors_are_rejected(self):
        root, _, child_hash = make_nested(self.temp_path, parent_extra={
            "mediaType": "application/vnd.ollama.image.tensor", "digest": "sha256:" + "e" * 64, "size": 2,
        })
        # Remove the descriptor from this parent while retaining a syntactically valid manifest.
        target = root / "manifests/registry.ollama.ai/library/demo/latest"
        parent = json.loads(target.read_bytes())
        parent["layers"] = [layer for layer in parent["layers"] if layer["mediaType"] != "application/vnd.docker.distribution.manifest.v2+json"]
        target.write_text(json.dumps(parent))
        result = inspect_model("demo", child_hash, {}, root=root)
        self.assertTrue(result["blocked"])
        self.temp.cleanup()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root, _, child_hash = make_nested(Path(self.temp.name), duplicates=True)
        result = inspect_model("demo", child_hash, {}, root=root)
        self.assertTrue(result["blocked"])


if __name__ == "__main__":
    unittest.main()
