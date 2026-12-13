"""Privacy-minimized, unprivileged macOS socket sampling for owned process trees."""
from __future__ import annotations

import ipaddress
import os
import platform
import re
import subprocess


class ProbeError(RuntimeError):
    """Socket state could not be established reliably."""


_LSOF = "/usr/sbin/lsof"
_PS = "/bin/ps"
_TIMEOUT = 5
_PID_LIMIT = 4096
_PID = re.compile(r"[0-9]+\Z")


def _run(argv: list[str]) -> str:
    try:
        result = subprocess.run(argv, check=True, capture_output=True, text=True,
                                timeout=_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProbeError("host process/socket observation unavailable") from None
    if result.stderr:
        raise ProbeError("host process/socket observation returned diagnostics")
    return result.stdout


def _fields(text: str) -> list[dict[str, str]]:
    """Decode lsof field output, preserving each file descriptor and TCP tag."""
    records: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in text.splitlines():
        if not line:
            continue
        field, value = line[0], line[1:]
        if field == "p":
            if current:
                records.append(current)
            if not _PID.fullmatch(value):
                raise ProbeError("invalid process observation")
            current = {"p": value}
        elif field == "f":
            if not current:
                raise ProbeError("incomplete socket observation")
            if "f" in current:
                records.append(current)
                current = {"p": current["p"], **({"c": current["c"]} if "c" in current else {})}
            current["f"] = value
        elif field in {"c", "n", "P"}:
            if not current:
                raise ProbeError("incomplete socket observation")
            if field in current:
                raise ProbeError("ambiguous socket observation")
            current[field] = value
        elif field == "T":
            if not current or "=" not in value:
                raise ProbeError("incomplete TCP state observation")
            key, detail = value.split("=", 1)
            key = "T" + key
            if key in current:
                raise ProbeError("ambiguous TCP state observation")
            current[key] = detail
        else:
            raise ProbeError("unsupported socket observation")
    if current:
        records.append(current)
    return records


def _tree(root: int, rows: str) -> set[int]:
    parents: dict[int, int] = {}
    for line in rows.splitlines():
        parts = line.split()
        if len(parts) != 2 or not all(_PID.fullmatch(part) for part in parts):
            raise ProbeError("invalid process tree observation")
        pid, ppid = map(int, parts)
        if pid in parents:
            raise ProbeError("ambiguous process tree observation")
        parents[pid] = ppid
    if root not in parents:
        raise ProbeError("requested process is unavailable")
    descendants = {root}
    changed = True
    while changed:
        changed = False
        for pid, ppid in parents.items():
            if ppid in descendants and pid not in descendants:
                descendants.add(pid)
                changed = True
    if len(descendants) > _PID_LIMIT:
        raise ProbeError("process tree exceeds observation limit")
    return descendants


def _parents(rows: str) -> dict[int, int]:
    parents = {}
    for line in rows.splitlines():
        parts = line.split()
        if len(parts) != 2 or not all(_PID.fullmatch(part) for part in parts):
            raise ProbeError("invalid process tree observation")
        pid, ppid = map(int, parts)
        if pid in parents:
            raise ProbeError("ambiguous process tree observation")
        parents[pid] = ppid
    return parents


def _verify_stability(before: str, after: str, roots: set[int], owners: set[int]) -> None:
    """Check only roots and PIDs actually owning sampled connected sockets."""
    first, second = _parents(before), _parents(after)
    for pid in roots | owners:
        if pid not in first or pid not in second or first[pid] != second[pid]:
            raise ProbeError("sampled process ownership changed")


def _live_pids(pids: set[int], roots: set[int]) -> set[int]:
    """Remove exited descendants before lsof; signal zero only checks existence."""
    live = set()
    for pid in pids:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            if pid in roots:
                raise ProbeError("required process exited before observation") from None
            continue
        except (PermissionError, OSError):
            raise ProbeError("process existence could not be verified") from None
        live.add(pid)
    if not roots <= live:
        raise ProbeError("required process is unavailable")
    return live


def _endpoint(value: str) -> tuple[str, int]:
    # lsof renders IPv6 endpoints as [address]:port and IPv4 as address:port.
    if value.startswith("["):
        close = value.find("]:")
        if close < 0:
            raise ProbeError("invalid network endpoint")
        address, port = value[1:close], value[close + 2:]
    else:
        if value.count(":") != 1:
            raise ProbeError("invalid network endpoint")
        address, port = value.rsplit(":", 1)
    try:
        ip = ipaddress.ip_address(address)
        number = int(port)
    except ValueError as exc:
        raise ProbeError("invalid network endpoint") from exc
    if not 0 <= number <= 65535:
        raise ProbeError("invalid network endpoint")
    return str(ip), number


def _sample_records(records: list[dict[str, str]], expected: set[int]) -> set[tuple[str, str, int, str]]:
    result = set()
    for rec in records:
        if int(rec["p"]) not in expected:
            continue
        name, state = rec.get("n"), rec.get("TST")
        if not name or state == "LISTEN" or "->" not in name:
            continue
        _local, peer = name.split("->", 1)
        ip, port = _endpoint(peer)
        proto = rec.get("P", "TCP")
        if state is None and proto not in {"UDP", "UDP6"}:
            raise ProbeError("connected socket state unavailable")
        state = state or "CONNECTED"
        result.add((proto, ip, port, state))
    return result


def sample(root_pid: int) -> dict[str, set[tuple[str, str, int, str]]]:
    """Sample connected TCP peers for the harness and Ollama-owned trees only."""
    if platform.system() != "Darwin":
        raise ProbeError("macOS socket observation is unavailable")
    if isinstance(root_pid, bool) or not isinstance(root_pid, int) or root_pid <= 0:
        raise ProbeError("invalid harness process identifier")
    listener_text = _run([_LSOF, "-nP", "-a", "-iTCP:11434", "-sTCP:LISTEN", "-FpcfnPT", "-Ts"])
    listeners = _fields(listener_text)
    listening = [r for r in listeners if r.get("TST") == "LISTEN" and r.get("n", "").endswith(":11434")]
    owners = {int(r["p"]) for r in listening}
    if len(owners) != 1 or len(listening) != 1:
        raise ProbeError("Ollama listener is unavailable or ambiguous")
    if listening[0].get("c") != "ollama":
        raise ProbeError("Ollama listener owner is unexpected")
    listener = next(iter(owners))
    tree = _run([_PS, "-axo", "pid=,ppid="])
    harness_ids = _tree(root_pid, tree)
    ollama_ids = _tree(listener, tree)
    if harness_ids & ollama_ids:
        raise ProbeError("process scopes overlap")
    if len(harness_ids | ollama_ids) > _PID_LIMIT:
        raise ProbeError("process scope exceeds observation limit")
    harness_ids = _live_pids(harness_ids, {root_pid})
    ollama_ids = _live_pids(ollama_ids, {listener})
    scoped = harness_ids | ollama_ids
    id_arg = ",".join(str(pid) for pid in sorted(scoped))
    records = _fields(_run([_LSOF, "-nP", "-a", "-p", id_arg, "-i", "-FpcfnPT", "-Ts"]))
    listener_seen = any(int(r["p"]) == listener and r.get("c") == "ollama" and
                        r.get("TST") == "LISTEN" and r.get("n", "").endswith(":11434")
                        for r in records)
    if not listener_seen:
        raise ProbeError("Ollama listener changed during observation")
    final_listener = _fields(_run([_LSOF, "-nP", "-a", "-p", str(listener),
                                   "-iTCP:11434", "-sTCP:LISTEN", "-FpcfnPT", "-Ts"]))
    if not any(int(r["p"]) == listener and r.get("c") == "ollama" and
               r.get("TST") == "LISTEN" and r.get("n", "").endswith(":11434") for r in final_listener):
        raise ProbeError("Ollama listener changed during observation")
    output = {"harness": set(), "ollama": set()}
    owners_by_scope = {"harness": set(), "ollama": set()}
    for label, ids in (("harness", harness_ids), ("ollama", ollama_ids)):
        subset = [r for r in records if int(r["p"]) in ids]
        output[label] = _sample_records(subset, ids)
        owners_by_scope[label] = {int(r["p"]) for r in subset
                                  if r.get("n") and "->" in r["n"] and r.get("TST") != "LISTEN"}
    final_tree = _run([_PS, "-axo", "pid=,ppid="])
    _verify_stability(tree, final_tree, {root_pid, listener},
                      owners_by_scope["harness"] | owners_by_scope["ollama"])
    fresh_harness, fresh_ollama = _tree(root_pid, final_tree), _tree(listener, final_tree)
    for pid in owners_by_scope["harness"]:
        if pid not in fresh_harness:
            raise ProbeError("harness socket ownership changed")
    for pid in owners_by_scope["ollama"]:
        if pid not in fresh_ollama:
            raise ProbeError("Ollama socket ownership changed")
    return output
