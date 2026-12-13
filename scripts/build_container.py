#!/usr/bin/env python3
"""Build the offline Supercracker core guest image using the local Docker daemon."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
BASE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
TARGET = "supercracker-core:local"
BASE_DIGEST = "sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"


def _docker(host: str, args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "-H", host, *args], check=False, stdin=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True, **kwargs)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--action", choices=("build",), default="build")
    args = parser.parse_args(argv)
    try:
        from supercracker.inventory import local_docker_host, source_digest

        if os.environ.get("BUILDX_BUILDER"):
            print("BUILDX_BUILDER override is not permitted.", file=sys.stderr)
            return 1
        host = local_docker_host()

        # Resolve and verify the image's local RepoDigest before any build request.
        result = _docker(host, ["image", "inspect", BASE, "--format", "{{json .RepoDigests}}"],
                         stdout=subprocess.PIPE)
        if result.returncode or f"python@{BASE_DIGEST}" not in result.stdout:
            print("Pinned base image is not available locally; refusing network access.", file=sys.stderr)
            return 1
        digest = source_digest(ROOT)
        command = ["docker", "build", "--network=none", "--pull=false",
                   "--label", f"org.supercracker.source={digest}",
                   "--tag", TARGET, str(ROOT)]
        return _docker(host, command[1:], stdout=None).returncode
    except (OSError, ValueError) as exc:
        print(f"Cannot build core image: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
