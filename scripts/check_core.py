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
    "run.py", "common.py", "agent_run.py", "agent_policy.py", "dashboard.py",
    "advisory.py", "inventory.py", "code_run.py", "tools_run.py",
)
# Local modules used directly or lazily by the core entrypoints.
ALLOWED_LOCAL = frozenset({
    "run", "common", "agent_run", "agent_policy", "dashboard", "advisory",
    "inventory", "code_run", "tools_run",
})
STDLIB = frozenset(sys.stdlib_module_names)
MANIFEST_BUDGET = {"python": 0, "npm_runtime": 0}


def _imports(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name.split(".", 1)[0], node
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.module.split(".", 1)[0], node


def check(root: Path = ROOT) -> list[str]:
    errors = []
    local_names = {path.stem for path in root.glob("*.py")}
    for filename in CORE_FILES:
        path = root / filename
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=filename)
        except (OSError, SyntaxError, UnicodeError) as exc:
            errors.append(f"{filename}: cannot parse: {exc}")
            continue
        for name, node in _imports(tree):
            if name in local_names:
                if name not in ALLOWED_LOCAL:
                    errors.append(f"{filename}:{node.lineno}: unapproved local import {name!r}")
            elif name not in STDLIB:
                errors.append(f"{filename}:{node.lineno}: non-stdlib import {name!r}")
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


def main() -> int:
    errors = check()
    if errors:
        print("Core policy violations:\n" + "\n".join(f"- {error}" for error in errors), file=sys.stderr)
        return 1
    print("Core policy OK: standard-library imports and zero runtime package budget.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
