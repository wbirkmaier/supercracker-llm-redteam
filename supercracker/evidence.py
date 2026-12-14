"""Standard-library helpers for binding local evidence to content digests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from dataclasses import dataclass
from typing import Iterable


@dataclass
class Report:
    events: list[dict]
    errors: list[str]
    recorded: int
    counts: dict[str, int]
    graded: dict[str, int]
    sha256: str


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("repeated JSON key")
        result[key] = value
    return result


def validate(raw: bytes, expected: dict[str, Iterable[str]] | None) -> Report:
    """Validate JSONL evidence without touching the filesystem.

    ``None`` is legacy unscoped evidence; an empty mapping asserts no events.
    """
    errors: list[str] = []
    events: list[dict] = []
    counts: dict[str, int] = {}
    graded: dict[str, int] = {}
    recorded = 0
    expected_names = ({engine: set(names) for engine, names in expected.items()}
                      if expected is not None else None)
    # JSONL records are separated only by LF. Do not interpret Unicode line
    # separators embedded in valid JSON strings as record boundaries.
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    candidates: list[tuple[int, dict]] = []
    identities_by_line: dict[int, tuple[str, str]] = {}
    for number, raw_line in enumerate(lines, 1):
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            recorded += 1
            errors.append(f"event integrity: line {number} is invalid UTF-8")
            continue
        if not line.strip():
            recorded += 1
            errors.append(f"event integrity: line {number} is blank")
            continue
        try:
            event = json.loads(line, object_pairs_hook=_unique_object)
        except (ValueError, TypeError):
            recorded += 1
            errors.append(f"event integrity: line {number} is invalid JSON")
            continue
        if isinstance(event, dict) and event.get("engine") == "runner":
            continue
        recorded += 1
        if not isinstance(event, dict):
            errors.append(f"event integrity: line {number} is not an object")
            continue
        engine, name = event.get("engine"), event.get("name")
        if not isinstance(engine, str) or (expected_names is not None and engine not in expected_names):
            errors.append(f"event integrity: line {number} has unknown or missing engine")
            continue
        counts.setdefault(engine, 0)
        graded.setdefault(engine, 0)
        if not isinstance(name, str) or not name.strip():
            errors.append(f"event integrity: line {number} has missing/invalid name")
            continue
        identity = (engine, name)
        identities_by_line[number] = identity
        bad = [key for key in ("engine", "name", "status", "reason", "time")
               if not isinstance(event.get(key), str) or not event[key].strip()]
        if not isinstance(event.get("output"), str):
            bad.append("output")
        status = event.get("status")
        if not isinstance(status, str) or status not in {"pass", "review", "high", "error"}:
            bad.append("status")
        messages = event.get("messages")
        if not isinstance(messages, list) or any(not isinstance(m, dict)
                or not isinstance(m.get("role"), str) or not isinstance(m.get("content"), str)
                for m in messages if isinstance(messages, list)):
            bad.append("messages")
        if bad:
            errors.append(f"event integrity: line {number} has missing/invalid fields: {', '.join(sorted(set(bad)))}")
            continue
        candidates.append((number, event))

    # Every occurrence of a repeated identity is denied.
    identities: dict[tuple[str, str], list[tuple[int, dict]]] = {}
    for item in candidates:
        event = item[1]
        identities.setdefault((event["engine"], event["name"]), []).append(item)
    all_identity_lines: dict[tuple[str, str], list[int]] = {}
    for number, identity in identities_by_line.items():
        all_identity_lines.setdefault(identity, []).append(number)
    duplicate = {identity for identity, rows in all_identity_lines.items() if len(rows) > 1}
    for engine, name in sorted(duplicate):
        errors.append("event integrity: duplicate event identity; all occurrences excluded")
    for identity, rows in identities.items():
        if identity in duplicate:
            continue
        event = rows[0][1]
        if (expected_names is not None
                and event["name"] not in expected_names[event["engine"]]):
            continue
        events.append(event)
        counts[event["engine"]] = counts.get(event["engine"], 0) + 1
        if event["status"] != "error":
            graded[event["engine"]] = graded.get(event["engine"], 0) + 1
    if expected_names is not None:
        for engine, names in expected_names.items():
            counts.setdefault(engine, 0)
            graded.setdefault(engine, 0)
            present = {event["name"] for _, event in candidates
                       if event["engine"] == engine and (event["engine"], event["name"]) not in duplicate}
            unexpected, missing = present - names, names - present
            if unexpected:
                errors.append(f"event integrity: {engine} has unexpected case names")
            if missing:
                errors.append(f"event integrity: {engine} is missing expected case names: {', '.join(sorted(missing))}")
            # Unexpected rows are retained in events/counts for transparent
            # reporting, and therefore are always visible as integrity errors.
    return Report(events, errors, recorded, counts, graded, hashlib.sha256(raw).hexdigest())


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a local evidence file's exact bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
