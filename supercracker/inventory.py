"""Offline inventory of selected harness environments; installed is not used."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
import subprocess

ENGINES = ("garak", "pyrit", "promptfoo", "code", "tools", "agent", "assurance", "iac")
EXPECTED = {"garak": "0.18.0", "pyrit": "1.2.1"}
EXPECTED_PROMPTFOO = "0.127.0"
CORE_HASHES = (
    "supercracker-llm-redteam",
    "supercracker/__init__.py", "supercracker/cli.py", "supercracker/common.py",
    "supercracker/worker.py", "supercracker/inventory.py", "supercracker/dashboard.py",
    "supercracker/advisory.py",
    "supercracker/provenance.py", "supercracker/guest.py", "supercracker/sandbox.py",
    "supercracker/host_monitor.py", "supercracker/socket_probe.py",
    "supercracker/evidence.py",
    "supercracker/assessment.py", "supercracker/comparison.py",
    "Dockerfile", ".dockerignore", "scripts/build_container.py",
)
ADAPTER_HASHES = {
    "garak": ("supercracker/garak_run.py", "adapters/garak/pyproject.toml", "adapters/garak/uv.lock"),
    "pyrit": ("supercracker/pyrit_run.py", "adapters/pyrit/pyproject.toml", "adapters/pyrit/uv.lock"),
    "promptfoo": ("supercracker/promptfoo_run.py", "package.json", "package-lock.json", ".node/package-lock.json"),
    "code": ("supercracker/code_run.py",), "tools": ("supercracker/tools_run.py",),
    "agent": ("supercracker/agent_run.py", "supercracker/agent_policy.py"),
    "assurance": ("supercracker/assurance.py",), "iac": ("supercracker/iac.py",),
}

CORE_IMAGE_FILES = (
    "supercracker/__init__.py", "supercracker/common.py", "supercracker/agent_policy.py",
    "supercracker/agent_run.py", "supercracker/tools_run.py", "supercracker/code_run.py",
    "supercracker/guest.py", "Dockerfile", ".dockerignore",
)


def source_digest(root: Path, files=CORE_IMAGE_FILES) -> str:
    """Hash exact build inputs as sorted relative-path/content NUL-delimited bytes."""
    root = Path(root)
    digest = hashlib.sha256()
    for relative in sorted(files):
        path = root / relative
        if not _inside(root, path) or not path.is_file():
            raise ValueError(f"missing or unsafe source input: {relative}")
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def local_docker_host() -> str:
    """Return the verified local Unix Docker endpoint, rejecting remote/conflicting config."""
    try:
        context_name = os.environ.get("DOCKER_CONTEXT")
        if not context_name:
            shown = subprocess.run(["docker", "context", "show"], check=False,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True)
            if shown.returncode:
                raise ValueError("cannot determine Docker context")
            context_name = shown.stdout.strip()
        if not context_name or context_name.startswith("-"):
            raise ValueError("invalid Docker context")
        inspected = subprocess.run(
            ["docker", "context", "inspect", context_name, "--format",
             '{{(index .Endpoints "docker").Host}}'], check=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        if inspected.returncode:
            raise ValueError("cannot inspect selected Docker context")
        endpoint = inspected.stdout.strip()
        if not endpoint.startswith("unix://"):
            raise ValueError("Docker context must use a local Unix socket")
        socket_path = endpoint.removeprefix("unix://")
        approved = {"/var/run/docker.sock", "/run/docker.sock",
                    str(Path.home() / ".docker/run/docker.sock")}
        if socket_path not in approved:
            raise ValueError("Docker socket is not an approved local endpoint")
        configured = os.environ.get("DOCKER_HOST", "")
        if configured and configured != endpoint:
            raise ValueError("DOCKER_HOST conflicts with selected context endpoint")
        return endpoint
    except OSError as exc:
        raise ValueError("cannot verify local Docker endpoint") from exc


def _inside(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _read_json(root: Path, path: Path):
    if not _inside(root, path) or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return None


def _metadata(root: Path, site: Path):
    """Yield actual distribution metadata only; never follow metadata escapes."""
    if not _safe_dir(root, site):
        return
    for entry in sorted(site.iterdir()):
        if not _safe_dir(root, entry):
            continue
        if not (entry.name.endswith(".dist-info") or entry.name.endswith(".egg-info")):
            continue
        filename = "METADATA" if entry.name.endswith(".dist-info") else "PKG-INFO"
        meta = entry / filename
        if not _inside(root, meta) or not meta.is_file():
            continue
        name, version = None, None
        in_headers = True
        try:
            for line in meta.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line:
                    in_headers = False
                if not in_headers:
                    continue
                key, sep, value = line.partition(":")
                if sep and key.lower() == "name":
                    name = re.sub(r"[-_.]+", "-", value.strip()).lower()
                elif sep and key.lower() == "version":
                    version = value.strip()
        except OSError:
            continue
        if name and version:
            yield name, version


def _python_engine(root: Path, engine: str, packages: list, warnings: list):
    env = root / f".venv-{engine}"
    if not env.exists():
        warnings.append(f"{engine}: optional environment is missing")
        return
    if not _safe_dir(root, env):
        warnings.append(f"{engine}: environment escapes project; skipped")
        return
    sites = sorted(env.glob("lib/python*/site-packages"))
    if not sites:
        warnings.append(f"{engine}: site-packages metadata directory is missing")
    for site in sites:
        if not _safe_dir(root, site):
            warnings.append(f"{engine}: site-packages escapes project; skipped")
            continue
        found = False
        for name, version in _metadata(root, site):
            found = True
            packages.append(dict(ecosystem="python", engine=engine, name=name, version=version,
                                 direct=name == engine, source="installed-metadata"))
            if name == engine and version != EXPECTED[engine]:
                warnings.append(f"{engine}: installed {version} differs from expected pin {EXPECTED[engine]}")
        if not any(p["engine"] == engine and p["name"] == engine for p in packages):
            warnings.append(f"{engine}: expected direct distribution {engine} {EXPECTED[engine]} is missing")


def _node(root: Path, packages: list, warnings: list):
    nm, lockpath = root / "node_modules", root / "package-lock.json"
    lock = _read_json(root, lockpath)
    locked = lock.get("packages", {}) if isinstance(lock, dict) else {}
    if not nm.exists():
        warnings.append("promptfoo: node_modules is missing; installed snapshot unavailable")
    elif not _inside(root, nm):
        warnings.append("promptfoo: node_modules escapes project; skipped")
    elif not _safe_dir(root, nm):
        warnings.append("promptfoo: node_modules is a symlink or escapes project; skipped")
    else:
        # Restrict traversal to package roots directly in node_modules and beneath
        # each package's own nested node_modules; never inspect arbitrary subfolders.
        roots = []
        for child in nm.iterdir():
            if child.name.startswith(".") or child.name == "node_modules":
                continue
            if not _safe_dir(root, child):
                warnings.append("promptfoo: unsafe package directory skipped")
                continue
            if child.name.startswith("@") and child.is_dir():
                for scoped in child.iterdir():
                    if scoped.name != "node_modules" and _safe_dir(root, scoped):
                        roots.append(scoped)
                    elif scoped.name != "node_modules":
                        warnings.append("promptfoo: unsafe scoped package directory skipped")
            else:
                roots.append(child)
        seen = set()
        while roots:
            package = roots.pop(0)
            manifest = package / "package.json"
            if not _safe_dir(root, package) or manifest in seen or not _inside(root, manifest):
                continue
            seen.add(manifest)
            data = _read_json(root, manifest)
            if isinstance(data, dict) and isinstance(data.get("name"), str) and isinstance(data.get("version"), str):
                rel = package.relative_to(root).as_posix()
                key = rel
                entry = locked.get(key, {}) if isinstance(locked, dict) else {}
                direct = rel == "node_modules/promptfoo" and data["name"] == "promptfoo"
                packages.append(dict(ecosystem="node", engine="promptfoo", name=data["name"], version=data["version"],
                                     direct=direct, source="installed-package-json"))
                if isinstance(entry, dict) and entry.get("version") and entry["version"] != data["version"]:
                    warnings.append(f"promptfoo: installed {data['name']} {data['version']} differs from lockfile {entry['version']}")
                elif not isinstance(entry, dict) or not entry.get("integrity"):
                    warnings.append(f"promptfoo: lockfile integrity missing for installed package {data['name']} at {key}")
            nested = package / "node_modules"
            if _safe_dir(root, nested):
                for child in nested.iterdir():
                    if child.name == ".bin":
                        continue
                    if not _safe_dir(root, child):
                        warnings.append("promptfoo: unsafe nested package directory skipped")
                    elif child.name.startswith("@"):
                        for scoped in child.iterdir():
                            if scoped.name != "node_modules" and _safe_dir(root, scoped):
                                roots.append(scoped)
                            elif scoped.name != "node_modules":
                                warnings.append("promptfoo: unsafe nested scoped package directory skipped")
                    else:
                        roots.append(child)
    package = _read_json(root, root / "package.json")
    pinned = ((package or {}).get("devDependencies") or {}).get("promptfoo") if isinstance(package, dict) else None
    if pinned and pinned != EXPECTED_PROMPTFOO:
        warnings.append(f"promptfoo: expected pinned version {EXPECTED_PROMPTFOO}, found {pinned}")
    installed = next((p for p in packages if p["engine"] == "promptfoo" and p["direct"]), None)
    if pinned and installed and installed["version"] != pinned:
        warnings.append(f"promptfoo: installed {installed['version']} differs from expected pin {pinned}")
    node_meta = _read_json(root, root / ".node/node_modules/node/package.json")
    if isinstance(node_meta, dict) and isinstance(node_meta.get("version"), str):
        packages.append(dict(ecosystem="node", engine="promptfoo", name="node", version=node_meta["version"],
                             direct=False, source="runtime-metadata"))


def collect(root: Path, engines: list[str]) -> dict:
    root = Path(root).resolve()
    selected = list(dict.fromkeys(engines))
    if any(engine not in ENGINES for engine in selected):
        raise ValueError(f"engines must be selected from {', '.join(ENGINES)}")
    packages, warnings, hashes = [], [], {}
    selected_set = set(selected)
    if selected_set.intersection(ENGINES):
        for relative in CORE_HASHES:
            path = root / relative
            if path.exists():
                if _inside(root, path) and path.is_file():
                    hashes[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
                else:
                    warnings.append(f"unsafe or non-file harness path skipped: {relative}")
    if "garak" in selected_set:
        _python_engine(root, "garak", packages, warnings)
    if "pyrit" in selected_set:
        _python_engine(root, "pyrit", packages, warnings)
    if "promptfoo" in selected_set:
        _node(root, packages, warnings)
    for engine in selected:
        for relative in ADAPTER_HASHES[engine]:
            path = root / relative
            if path.exists():
                if _inside(root, path) and path.is_file():
                    hashes[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
                else:
                    warnings.append(f"unsafe or non-file harness path skipped: {relative}")
    return {"schema": 1, "python": __import__("platform").python_version(), "engines": selected,
            "packages": packages, "warnings": warnings, "hashes": hashes}


def _safe_dir(root: Path, path: Path) -> bool:
    """Only traverse real directories inside root; reject symlinks and escapes."""
    try:
        return not path.is_symlink() and path.is_dir() and _inside(root, path)
    except OSError:
        return False
