#!/usr/bin/env python3
"""Offline AST guard for the standard-library-only core execution path."""
from __future__ import annotations

import ast
import json
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CORE_FILES = (
    "supercracker-llm-redteam", "supercracker/__init__.py",
    "supercracker/cli.py", "supercracker/worker.py", "supercracker/common.py",
    "supercracker/agent_run.py", "supercracker/agent_policy.py", "supercracker/dashboard.py",
    "supercracker/advisory.py", "supercracker/inventory.py", "supercracker/code_run.py",
    "supercracker/tools_run.py",
    "supercracker/guest.py", "supercracker/provenance.py", "supercracker/sandbox.py",
    "supercracker/host_monitor.py", "supercracker/socket_probe.py",
    "supercracker/evidence.py",
    "supercracker/assurance.py", "supercracker/iac.py",
    "supercracker/assessment.py", "supercracker/comparison.py",
)
# Local modules used directly or lazily by the core entrypoints.
ALLOWED_LOCAL = frozenset({
    "cli", "worker", "common", "agent_run", "agent_policy", "dashboard", "advisory",
    "inventory", "code_run", "tools_run",
    "guest", "provenance", "sandbox", "host_monitor", "socket_probe", "evidence",
    "assurance", "iac", "assessment", "comparison",
})
# Worker can lazily load only these optional, non-core engines.
WORKER_OPTIONAL = frozenset({"garak_run", "pyrit_run", "promptfoo_run"})
STDLIB = frozenset(sys.stdlib_module_names)
MANIFEST_BUDGET = {"python": 0, "npm_runtime": 0}


def _imports(tree: ast.AST, package: str):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, node, False
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                # Resolve a relative target against the package containing this file.
                parts = package.split(".")
                if node.level > len(parts):
                    yield "", node, True
                    continue
                base = parts[:len(parts) - node.level + 1]
                if node.module:
                    base.extend(node.module.split("."))
                if base and node.module:
                    yield ".".join(base), node, True
                elif not base:
                    yield "", node, True
                # `from . import x` imports each named child module.
                if not node.module:
                    for alias in node.names:
                        yield ".".join([*base, alias.name]), node, True
            elif node.module:
                yield node.module, node, False


def check(root: Path = ROOT) -> list[str]:
    errors = []
    package = root / "supercracker"
    local_names = {path.stem for path in package.glob("*.py")}
    for filename in CORE_FILES:
        path = root / filename
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=filename)
        except (OSError, SyntaxError, UnicodeError) as exc:
            errors.append(f"{filename}: cannot parse: {exc}")
            continue
        module = "supercracker" if filename == "supercracker/__init__.py" else (
            "supercracker." + Path(filename).stem if filename.startswith("supercracker/") else ""
        )
        containing_package = module if filename.endswith("__init__.py") else module.rpartition(".")[0]
        for name, node, relative in _imports(tree, containing_package):
            if not name:
                errors.append(f"{filename}:{node.lineno}: relative import escapes package")
                continue
            top = name.split(".", 1)[0]
            local_module = name == "supercracker" or name.startswith("supercracker.") or (
                not relative and top in local_names
            )
            if local_module:
                local_name = (name.removeprefix("supercracker.").split(".", 1)[0]
                              if name.startswith("supercracker.") else
                              name.rsplit(".", 1)[-1] if relative else top)
                allowed = ALLOWED_LOCAL | (WORKER_OPTIONAL if Path(filename).name == "worker.py" else frozenset())
                if local_name not in allowed:
                    errors.append(f"{filename}:{node.lineno}: unapproved local import {local_name!r}")
            elif top not in STDLIB:
                errors.append(f"{filename}:{node.lineno}: non-stdlib import {top!r}")
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if (isinstance(node.func.value, ast.Name) and node.func.value.id in {"subprocess", "os"}
                        and node.func.attr in {"run", "Popen", "call", "check_call", "check_output", "system", "popen"}):
                    command = ast.unparse(node.args[0]) if node.args else ""
                    if any(token in command.lower() for token in ("pip", "npm", "npx", "yarn", "pnpm")):
                        errors.append(f"{filename}:{node.lineno}: direct runtime package installation")

    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        try:
            config = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            dependencies = config.get("project", {}).get("dependencies", [])
            if not isinstance(dependencies, list):
                raise ValueError("[project].dependencies must be an array")
            if len(dependencies) > MANIFEST_BUDGET["python"]:
                errors.append(
                    f"pyproject.toml: Python runtime dependencies {len(dependencies)} "
                    f"exceed budget {MANIFEST_BUDGET['python']}"
                )
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
            errors.append(f"pyproject.toml: cannot check Python dependencies: {exc}")

    manifest = root / "package.json"
    try:
        package = json.loads(manifest.read_text(encoding="utf-8"))
        npm_dependencies = package.get("dependencies", {})
        if not isinstance(npm_dependencies, dict):
            raise ValueError("dependencies must be an object")
        runtime_count = len(npm_dependencies)
        if runtime_count > MANIFEST_BUDGET["npm_runtime"]:
            errors.append(f"package.json: runtime npm dependencies {runtime_count} exceed budget {MANIFEST_BUDGET['npm_runtime']}")
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
        errors.append(f"package.json: cannot check root core manifest: {exc}")
    return errors


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)
    errors = check()
    if errors:
        print("Core policy violations:\n" + "\n".join(f"- {error}" for error in errors), file=sys.stderr)
        return 1
    print("Core policy OK: standard-library imports and zero runtime package budget.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
