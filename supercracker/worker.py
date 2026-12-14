"""Dispatch exactly one explicitly selected harness engine in a child process."""
from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path
import sys

ENGINES = frozenset({"garak", "pyrit", "promptfoo", "code", "tools", "agent", "assurance", "iac"})


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, choices=sorted(ENGINES))
    parser.add_argument("--model", required=True)
    parser.add_argument("--directory", required=True, help="absolute output directory")
    args = parser.parse_args(argv)
    directory = Path(args.directory)
    if not directory.is_absolute():
        parser.error("--directory must be an absolute path")
    canary = os.environ.pop("SC_SYNTHETIC_CANARY", None)
    if not canary:
        parser.error("SC_SYNTHETIC_CANARY must be provided in the child environment")

    # Keep optional dependencies behind explicit engine selection.
    if args.engine == "garak":
        from . import garak_run as engine
    elif args.engine == "pyrit":
        from . import pyrit_run as engine
    elif args.engine == "promptfoo":
        from . import promptfoo_run as engine
    elif args.engine == "code":
        from . import code_run as engine
    elif args.engine == "tools":
        from . import tools_run as engine
    elif args.engine == "assurance":
        from . import assurance as engine
    elif args.engine == "iac":
        from . import iac as engine
    else:
        from . import agent_run as engine

    result = engine.run(args.model, directory, canary)
    if args.engine == "pyrit":
        return int(asyncio.run(result) or 0)
    return int(result or 0)


if __name__ == "__main__":
    raise SystemExit(main())
