"""Read-only, local Ollama model provenance inspection (never loads a model)."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
_KNOWN_TYPES = {
    "application/vnd.ollama.image.model", "application/vnd.ollama.image.tensor",
    "application/vnd.ollama.image.adapter", "application/vnd.ollama.image.template",
    "application/vnd.ollama.image.params", "application/vnd.ollama.image.system",
    "application/vnd.ollama.image.messages", "application/vnd.ollama.image.projector",
    "application/vnd.ollama.image.license", "application/vnd.ollama.image.config",
}


def inspect_model(model, digest, info, *, expected=None, verify_blobs=False, root=None) -> dict:
    """Compare a model's reported digest with its local raw manifest.

    ``info`` is the already-received /api/show JSON object. No network requests,
    model loading, deserialization, or manifest content disclosure occurs here.
    ``root`` is a test seam for the Ollama models directory.
    """
    warnings, directives, layers = [], [], []
    model = str(model) if isinstance(model, str) else ""
    digest_value = digest if isinstance(digest, str) else ""
    expected_value = expected if isinstance(expected, str) else None
    manifest_hash = None
    effective_hash = None
    child_match = False
    blocked = False

    def warn(message, block=False):
        nonlocal blocked
        warnings.append(message)
        blocked = blocked or block

    def safe_path(path):
        """Reject symlinks in every traversed component beneath the model root."""
        try:
            relative = path.relative_to(base)
            current = base
            for part in relative.parts:
                current = current / part
                if current.is_symlink():
                    return False
            current.resolve().relative_to(base.resolve())
            return True
        except (OSError, ValueError):
            return False

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def bounded_read(path, limit):
        if not safe_path(path) or not path.is_file():
            raise OSError
        with path.open("rb") as stream:
            raw_bytes = stream.read(limit + 1)
        if len(raw_bytes) > limit:
            raise ValueError("file exceeds size limit")
        return raw_bytes

    if expected_value is not None:
        expected_value = expected_value.removeprefix("sha256:")
        if not _HEX.fullmatch(expected_value):
            warn("expected digest is invalid", True)
            expected_value = None
    reported = digest_value.removeprefix("sha256:")
    if digest_value and not _HEX.fullmatch(reported):
        warn("reported digest is invalid", True)
        reported = ""

    try:
        base = Path(root) if root is not None else Path(os.environ.get("OLLAMA_MODELS", "~/.ollama/models")).expanduser()
        base = base.expanduser()
        if base.is_symlink():
            raise OSError
        if not base.exists():
            raise FileNotFoundError
        if not base.is_dir():
            raise OSError
        registry = base / "manifests" / "registry.ollama.ai" / "library"
        if not registry.exists():
            raise FileNotFoundError
        if not registry.is_dir() or not safe_path(registry):
            raise OSError
        # Ollama model identifiers map to namespace/library/tag. Reject traversal.
        name = model.removeprefix("registry.ollama.ai/")
        parts = name.split(":", 1)
        tag = parts[1] if len(parts) == 2 else "latest"
        repo = parts[0]
        if "/" in repo:
            namespace, repo = repo.rsplit("/", 1)
        else:
            namespace = "library"
        if (not all(re.fullmatch(r"[A-Za-z0-9._-]+", p) for p in (namespace, repo, tag))
                or any(p in {".", ".."} for p in (namespace, repo, tag))):
            raise ValueError
        manifest = registry.parent / namespace / repo / tag
        if not safe_path(manifest):
            raise OSError
        if not manifest.is_file():
            raise FileNotFoundError
        if manifest.resolve().parent != manifest.parent.resolve():
            raise OSError
        raw = bounded_read(manifest, _MAX_MANIFEST_BYTES)
        manifest_hash = hashlib.sha256(raw).hexdigest()
        data = json.loads(raw, object_pairs_hook=unique_object)
        effective_hash = manifest_hash
        if isinstance(data, dict) and data.get("mediaType") == _DOCKER_MANIFEST:
            if not isinstance(data.get("layers"), list):
                raise ValueError("invalid Docker v2 layers")
            descriptors = [layer for layer in data["layers"] if isinstance(layer, dict) and layer.get("mediaType") == _DOCKER_MANIFEST]
            # A regular Docker v2 manifest with no child descriptor keeps ordinary
            # raw-manifest verification. Only the explicit one-child form gets
            # the narrowly validated parent/child exception.
            if descriptors:
                supported_parent_keys = {"schemaVersion", "mediaType", "config", "layers", "format", "runner"}
                if not {"schemaVersion", "mediaType", "config", "layers"}.issubset(data) or not set(data).issubset(supported_parent_keys) or data.get("schemaVersion") != 2 or len(descriptors) != 1:
                    raise ValueError("unsupported nested manifest parent")
                descriptor = descriptors[0]
                descriptor_keys = {"mediaType", "digest", "size"}
                if "name" in descriptor:
                    descriptor_keys.add("name")
                child_digest_value = f"sha256:{reported}" if reported else ""
                if set(descriptor) != descriptor_keys or descriptor.get("digest") != child_digest_value:
                    raise ValueError("nested manifest descriptor does not exactly identify the reported child")
                if "name" in descriptor and (not isinstance(descriptor["name"], str) or not descriptor["name"]):
                    raise ValueError("invalid nested manifest descriptor name")
                if not isinstance(descriptor.get("size"), int) or isinstance(descriptor.get("size"), bool) or descriptor["size"] < 0 or not reported:
                    raise ValueError("invalid nested manifest descriptor")
                child_path = base / "blobs" / f"sha256-{reported}"
                child_raw = bounded_read(child_path, _MAX_MANIFEST_BYTES)
                if len(child_raw) != descriptor["size"] or hashlib.sha256(child_raw).hexdigest() != reported:
                    raise ValueError("nested child blob size or digest mismatch")
                child = json.loads(child_raw, object_pairs_hook=unique_object)
                if not isinstance(child, dict) or not isinstance(child.get("layers"), list) or not child["layers"]:
                    raise ValueError("invalid nested child manifest")
                parent_without_descriptor = dict(data)
                parent_without_descriptor["layers"] = [layer for layer in data["layers"] if layer is not descriptor]
                if parent_without_descriptor != child:
                    raise ValueError("parent and child manifest contents differ")
                data = child
                effective_hash = reported
                child_match = True
                warn("validated local nested child manifest matching the reported digest")
        if not isinstance(data, dict) or not isinstance(data.get("layers"), list) or not data["layers"]:
            warn("manifest has no valid non-empty layer set", True)
            raise ValueError
        records = []
        config = data.get("config")
        if not isinstance(config, dict):
            warn("manifest config metadata is missing or invalid", True)
        else:
            records.append(("config", config))
        records.extend(("layer", layer) for layer in data["layers"])
        seen_digests = set()
        for role, layer in records:
            if not isinstance(layer, dict):
                warn("manifest contains invalid blob metadata", True)
                if role == "config":
                    warn("manifest config metadata is invalid", True)
                continue
            typ, blob_digest, size = layer.get("mediaType"), layer.get("digest"), layer.get("size")
            valid = (isinstance(blob_digest, str) and _DIGEST.fullmatch(blob_digest)
                     and isinstance(size, int) and not isinstance(size, bool) and size >= 0)
            if role == "config" and (not valid or not isinstance(typ, str)):
                warn("manifest config metadata is invalid", True)
            verification = "unverified"
            if not valid:
                warn(f"manifest {role} metadata is invalid", True)
            elif verify_blobs:
                match = _HEX.fullmatch(blob_digest.removeprefix("sha256:"))
                blob = base / "blobs" / ("sha256-" + blob_digest.removeprefix("sha256:")) if match else None
                if blob is None or not safe_path(blob) or not blob.is_file():
                    verification = "unavailable"
                    warn(f"requested {role} blob verification is unavailable", True)
                else:
                    try:
                        hasher, count = hashlib.sha256(), 0
                        with blob.open("rb") as stream:
                            while chunk := stream.read(1024 * 1024):
                                if count == 0 and chunk.startswith((b"MZ", b"\x7fELF", b"#!")):
                                    warn("blob begins with executable-like binary magic", True)
                                hasher.update(chunk)
                                count += len(chunk)
                        if count != size or hasher.hexdigest() != blob_digest.removeprefix("sha256:"):
                            verification = "mismatch"
                            warn(f"{role} blob digest or size verification failed", True)
                        else:
                            verification = "verified"
                    except OSError:
                        verification = "unavailable"
                        warn(f"requested {role} blob verification is unavailable", True)
            kind = str(typ or ("unknown" if role == "layer" else "config"))
            if "adapter" in kind.lower() or "lora" in kind.lower():
                warn("adapter/LoRA content is present; inspect its provenance")
                directives.append("Adapter/LoRA layer is present; verify its origin and compatibility.")
            if kind not in _KNOWN_TYPES:
                warn("unusual or additional layer type detected")
            if role == "layer" and isinstance(blob_digest, str):
                if blob_digest in seen_digests:
                    warn("duplicate layer digest detected (deduplicated blob reference)")
                seen_digests.add(blob_digest)
            layers.append({"type": kind, "digest": blob_digest if isinstance(blob_digest, str) else None,
                           "role": role,
                           "size": size if isinstance(size, int) else None, "verification": verification})
        for key in ("system", "template", "messages", "parameters"):
            if key in data:
                warn(f"manifest {key} metadata is present")
        if isinstance(info, dict):
            for key in ("system", "template", "parameters", "messages"):
                if key in info:
                    warn(f"/api/show {key} metadata is present")
    except FileNotFoundError:
        warn("local manifest is missing; provenance is unknown")
        if verify_blobs or expected_value is not None:
            warn("required provenance verification cannot be completed", True)
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError):
        warn("local manifest is unavailable or invalid", True)

    if (verify_blobs or expected_value is not None) and not reported:
        warn("reported digest is missing or invalid for required verification", True)
    if manifest_hash and reported and manifest_hash != reported and not child_match:
        warn("reported digest does not match raw manifest SHA256", True)
    if expected_value and effective_hash and expected_value != effective_hash:
        warn("effective manifest does not match independently expected digest", True)
    if expected_value and reported and expected_value != reported:
        warn("reported digest conflicts with independently expected digest", True)
    if blocked:
        status = "mismatch"
    elif not manifest_hash:
        status = "unknown"
    elif expected_value and expected_value == effective_hash and (not reported or reported == effective_hash):
        status = "matched"
    else:
        status = "inspected"
    if status != "matched":
        directives.append("Do not treat this model as trusted; obtain an independently trusted digest and resolve warnings.")
    for key in ("system", "template", "messages", "parameters"):
        if isinstance(info, dict) and key in info:
            directive = f"/api/show {key} directive is present; review locally without disclosing its contents."
            if directive not in directives:
                directives.append(directive)
    if any("system" in warning or "template" in warning or "messages" in warning or "parameters" in warning for warning in warnings):
        directives.append("Manifest contains system/template/messages/parameter directives; review them locally without exposing content.")
    directives.append("Blob hashing and magic checks do not prove files are non-binary, benign, or guardrail-safe.")
    return {"status": status, "blocked": bool(blocked), "model": model, "digest": digest_value or None,
            "expected": expected_value, "manifest_sha256": manifest_hash,
            "effective_manifest_sha256": effective_hash,
            "nested_child_validated": child_match, "layers": layers,
            "warnings": warnings, "directives": directives}
