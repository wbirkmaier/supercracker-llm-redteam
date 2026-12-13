#!/usr/bin/env python3
"""Discover and run the repository's offline unittest suite."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", default="test_*.py",
                        help="unittest discovery filename pattern (default: test_*.py)")
    args = parser.parse_args(argv)

    # CI invokes this executable directly; restart in isolated mode so site
    # customizations cannot affect the standard-library test environment.
    if not sys.flags.no_site:
        environment = dict(os.environ, PYTHONNOUSERSITE="1")
        return subprocess.call([sys.executable, "-S", str(Path(__file__).resolve()),
                                "--pattern", args.pattern], cwd=ROOT, env=environment)

    sys.path.insert(0, str(ROOT))
    suite = unittest.defaultTestLoader.discover(
        str(ROOT / "tests"), pattern=args.pattern, top_level_dir=str(ROOT)
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
