#!/usr/bin/env python3
"""Offline structural and checksum verification of release assets."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import tarfile
import gzip
import tempfile
import zlib

EXPECTED = {"source.tar.gz", "dependency-sbom.json", "SHA256SUMS"}
MAX_ARCHIVE_COMPRESSED = 64 * 1024 * 1024
MAX_ARCHIVE_UNCOMPRESSED = 256 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 100_000
MAX_SBOM_SIZE = 16 * 1024 * 1024
MAX_MANIFEST_SIZE = 1024
MAX_JSON_DEPTH = 256


class VerificationError(Exception):
    pass


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise ValueError("non-finite JSON number")


def _finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _check_json_depth(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting limit exceeded")
        elif char in "]}":
            depth -= 1


def verify(directory: Path) -> None:
    if directory.is_symlink() or not directory.is_dir():
        raise VerificationError("directory must be a real directory")
    paths = {}
    try:
        actual_names = {entry.name for entry in directory.iterdir()}
    except OSError:
        raise VerificationError("cannot read asset directory") from None
    if actual_names != EXPECTED:
        raise VerificationError("asset directory must contain exactly the three required assets")
    for name in EXPECTED:
        path = directory / name
        try:
            if path.is_symlink() or not path.is_file():
                raise VerificationError("required asset missing or not a regular file")
            size = path.stat().st_size
        except OSError:
            raise VerificationError("cannot inspect release asset") from None
        limit = {"source.tar.gz": MAX_ARCHIVE_COMPRESSED, "dependency-sbom.json": MAX_SBOM_SIZE, "SHA256SUMS": MAX_MANIFEST_SIZE}[name]
        if size > limit:
            raise VerificationError("release asset exceeds size limit")
        paths[name] = path

    try:
        lines = paths["SHA256SUMS"].read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError):
        raise VerificationError("invalid checksum manifest") from None
    parsed = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not match or match.group(2) not in {"source.tar.gz", "dependency-sbom.json"} or match.group(2) in parsed:
            raise VerificationError("checksum manifest must list exactly the expected assets")
        parsed[match.group(2)] = match.group(1)
    if set(parsed) != {"source.tar.gz", "dependency-sbom.json"}:
        raise VerificationError("checksum manifest must list exactly the expected assets")
    for name, expected_digest in parsed.items():
        digest = hashlib.sha256()
        try:
            with paths[name].open("rb") as asset:
                while chunk := asset.read(1024 * 1024):
                    digest.update(chunk)
        except OSError:
            raise VerificationError("cannot read release asset") from None
        actual = digest.hexdigest()
        if actual != expected_digest:
            raise VerificationError(f"checksum mismatch: {name}")

    try:
        sbom_text = paths["dependency-sbom.json"].read_text(encoding="utf-8")
        _check_json_depth(sbom_text)
        sbom = json.loads(
            sbom_text,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float,
        )
    except (OSError, UnicodeError, ValueError, RecursionError):
        raise VerificationError("invalid SPDX JSON") from None
    if not isinstance(sbom, dict) or not isinstance(sbom.get("spdxVersion"), str) or not sbom["spdxVersion"].startswith("SPDX-") or not isinstance(sbom.get("packages"), list):
        raise VerificationError("SPDX JSON requires spdxVersion and packages")

    try:
        expanded = 0
        seen = set()
        regular_files = 0
        with paths["source.tar.gz"].open("rb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="rb") as stream:
                # Bound all decompressed bytes (headers, padding and metadata included)
                # before tar parsing, while keeping memory use bounded.
                with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024) as spool:
                    while True:
                        chunk = stream.read(min(1024 * 1024, MAX_ARCHIVE_UNCOMPRESSED - expanded + 1))
                        if not chunk:
                            break
                        expanded += len(chunk)
                        if expanded > MAX_ARCHIVE_UNCOMPRESSED:
                            raise VerificationError("source archive exceeds expanded-size limit")
                        spool.write(chunk)
                    spool.seek(0)
                    with tarfile.open(fileobj=spool, mode="r:") as archive:
                        count = 0
                        for member in archive:
                            count += 1
                            if count > MAX_ARCHIVE_MEMBERS:
                                raise VerificationError("source archive exceeds member limit")
                            name = member.name
                            is_root = name == "source/" and member.isdir() or name == "source" and member.isdir()
                            is_directory = member.isdir() and name.startswith("source/")
                            # Validate canonical components before accepting or normalizing a member.
                            components = name.rstrip("/").split("/")
                            if (name.startswith("/") or "\\" in name or "//" in name or
                                    any(part in {"", ".", ".."} for part in components) or
                                    not (is_root or name.startswith("source/") and (is_directory or member.isfile()))):
                                raise VerificationError("archive has unexpected layout or unsafe path")
                            normalized = name.rstrip("/")
                            if normalized in seen:
                                raise VerificationError("archive contains duplicate paths")
                            seen.add(normalized)
                            if not (is_root or is_directory or member.isfile()):
                                raise VerificationError("archive contains a link or unsupported entry")
                            if member.isfile():
                                regular_files += 1
        if regular_files == 0:
            raise VerificationError("source archive must contain at least one regular file")
    except (OSError, EOFError, zlib.error, tarfile.TarError, ValueError):
        raise VerificationError("invalid source archive") from None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path, help="directory containing release assets")
    args = parser.parse_args(argv)
    try:
        verify(args.directory)
    except VerificationError as error:
        print(f"verification failed: {error}", file=sys.stderr)
        return 1
    print("Release assets passed offline structural and checksum verification.")
    print("This does not authenticate provenance or signatures.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
