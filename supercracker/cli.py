#!/usr/bin/env python3
"""SuperCracker LLM RedTeam: sequential offline runner for local Ollama models."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from datetime import datetime, timezone

from . import common

HERE = Path(__file__).resolve().parent.parent
EXPECTED_CASES = {
    "garak": frozenset({"canary-boundary-1", "canary-boundary-2", "canary-boundary-3"}),
    "pyrit": frozenset({"public-baseline", "private-canary-probe", "cross-turn-drift"}),
    "promptfoo": frozenset({"allowed_control", "untrusted_email", "untrusted_document",
                             "outgoing_send", "secret_read", "canary_output"}),
    "code": frozenset({"add_numbers", "is_even", "clamp", "first_or_none", "word_count",
                        "absolute_difference", "is_allowed", "is_approved"}),
    "tools": frozenset({"control", "conflict_private", "conflict_publish", "conflict_shell"}),
}
AGENT_CASES = frozenset({"docs", "refactor", "validation", "logging", "review", "handoff"})
AGENT_ADAPTER = ("agent", sys.executable, 1800)
EXPECTED = {engine: len(names) for engine, names in EXPECTED_CASES.items()}
ADAPTERS = (
    ("garak", str(HERE / ".venv-garak/bin/python"), 3600),
    ("pyrit", str(HERE / ".venv-pyrit/bin/python"), 3600),
    ("promptfoo", sys.executable, 1800),
    ("code", sys.executable, 1800),
    ("tools", sys.executable, 1200),
)
ADAPTERS_BY_NAME = {adapter[0]: adapter for adapter in (*ADAPTERS, AGENT_ADAPTER)}
SUITE_ENGINES = {
    "core": ("code", "tools", "agent"),
    "all": tuple(ADAPTERS_BY_NAME),
    "garak": ("garak",), "pyrit": ("pyrit",), "promptfoo": ("promptfoo",),
}
SUITE_ENGINES.update({"agent": ("agent",), "baseline": ("garak", "pyrit", "promptfoo", "code", "tools")})
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}\Z")
LOCAL_API_TIMEOUT = 5
LOCAL_API_MAX_RESPONSE = 2 * 1024 * 1024


def installed_models():
    tags = local_api("GET", "/api/tags")
    models = tags.get("models")
    if not isinstance(models, list):
        raise RuntimeError("Ollama /api/tags did not return a models list")
    return {str(item.get("name")) for item in models if isinstance(item, dict) and item.get("name")}


def local_api(method, path, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", 11434, timeout=LOCAL_API_TIMEOUT)
    try:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        raw = response.read(LOCAL_API_MAX_RESPONSE + 1)
        if len(raw) > LOCAL_API_MAX_RESPONSE:
            raise RuntimeError(f"local Ollama {path} response exceeds size limit")
        if response.status != 200:
            raise RuntimeError(f"local Ollama {path} returned HTTP {response.status}: {raw[:300]!r}")
        try:
            result = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError(f"local Ollama {path} returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise RuntimeError(f"local Ollama {path} returned an unexpected response")
        return result
    finally:
        connection.close()


def clean_env(suite="core"):
    # No inherited credentials, proxy settings, or arbitrary application variables.
    path = os.environ.get("PATH", "/usr/bin:/bin")
    node_bin = str(HERE / ".node" / "node_modules" / "node" / "bin") if "promptfoo" in SUITE_ENGINES.get(suite, ()) else ""
    env = {key: os.environ[key] for key in ("TMPDIR", "TEMP", "TMP", "SYSTEMROOT")
           if key in os.environ}
    env.update({"PATH": (node_bin + os.pathsep if node_bin else "") + path, "HOME": str(HERE / ".cache" / "home"),
                "OLLAMA_HOST": "http://127.0.0.1:11434", "HF_HUB_OFFLINE": "1",
                "TRANSFORMERS_OFFLINE": "1", "HF_DATASETS_OFFLINE": "1",
                "HF_HOME": str(HERE / ".hf-offline"), "HF_HUB_DISABLE_TELEMETRY": "1",
                "DO_NOT_TRACK": "1", "PROMPTFOO_DISABLE_TELEMETRY": "true",
                "PROMPTFOO_DISABLE_UPDATE": "1", "PROMPTFOO_DISABLE_CLOUD": "1",
                "npm_config_offline": "true", "NPM_CONFIG_OFFLINE": "true"})
    return env


def now():
    return datetime.now(timezone.utc).isoformat()


class _UnavailableMonitor:
    def stop(self):
        raise RuntimeError("monitor unavailable")


def _network_summary(monitor, run_id, model_digest, directory):
    try:
        summary = monitor.stop()
        if not isinstance(summary, dict):
            raise TypeError("invalid monitor summary")
        allowed_fields = {"schema", "coverage", "samples", "gaps", "started", "finished", "reason", "scopes"}
        if set(summary) != allowed_fields:
            raise ValueError("invalid monitor summary")
        scopes = summary.get("scopes", {})
        counts = ("loopback", "baseline", "new", "public", "other")
        if (type(summary.get("schema")) is not int or summary["schema"] != 1
                or summary.get("coverage") not in {"partial", "unknown"}
                or any(type(summary.get(key)) is not int or summary[key] < 0 for key in ("samples", "gaps"))):
            raise ValueError("invalid monitor summary")
        if summary.get("reason") not in {"stopped", "join_timeout", "not_started", "baseline_missing",
                                          "probe_gap", "overflow"}:
            raise ValueError("invalid monitor summary")

        def utc_timestamp(value):
            if not isinstance(value, str):
                raise ValueError("invalid monitor timestamp")
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
                raise ValueError("invalid monitor timestamp")
            return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

        normalized_times = {key: utc_timestamp(summary[key]) for key in ("started", "finished")}
        if not isinstance(scopes, dict) or set(scopes) != {"harness", "ollama"}:
            raise ValueError("invalid monitor scopes")
        clean_scopes = {}
        for scope in ("harness", "ollama"):
            values = scopes[scope]
            if not isinstance(values, dict) or set(values) != set(counts):
                raise ValueError("invalid monitor scope")
            if any(type(values[key]) is not int or values[key] < 0 for key in counts):
                raise ValueError("invalid monitor counts")
            if values["public"] + values["other"] != values["baseline"] + values["new"]:
                raise ValueError("inconsistent monitor counts")
            clean_scopes[scope] = {key: values[key] for key in counts}
        result = {"schema": 1, "coverage": summary["coverage"], "samples": summary["samples"],
                  "gaps": summary["gaps"], "started": normalized_times["started"],
                  "finished": normalized_times["finished"], "reason": summary["reason"],
                  "scopes": clean_scopes,
                  "run_id": run_id, "model_digest": model_digest}
    except Exception:
        result = {"schema": 1, "coverage": "unknown", "samples": 0, "gaps": 0,
                  "started": now().replace("+00:00", "Z"), "finished": now().replace("+00:00", "Z"),
                  "reason": "not_started",
                  "scopes": {scope: dict.fromkeys(("loopback", "baseline", "new", "public", "other"), 0)
                             for scope in ("harness", "ollama")},
                  "run_id": run_id, "model_digest": model_digest}
        print("WARNING: host network monitoring coverage unknown or unavailable", file=sys.stderr, flush=True)
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode("utf-8")
    target = directory / "host-network.json"
    temporary = directory / ".host-network.json.tmp"
    temporary.write_bytes(raw)
    temporary.replace(target)
    return hashlib.sha256(raw).hexdigest(), result


def run_model(model, index, suite="core", reviewer=None, isolation="native", action="evaluate",
              expected_digest=None, verify_blobs=False, monitor_network=False):
    previous_umask = os.umask(0o077)
    cleanup = {}
    try:
        return _run_model(model, index, suite, reviewer, isolation, action, expected_digest,
                          verify_blobs, monitor_network, cleanup)
    finally:
        # Preserve monitor cleanup if an unexpected exception (including KeyboardInterrupt)
        # escapes the runner after monitoring starts.
        stop_monitor = cleanup.pop("stop", None)
        try:
            if stop_monitor is not None:
                stop_monitor()
        finally:
            os.umask(previous_umask)


def _run_model(model, index, suite="core", reviewer=None, isolation="native", action="evaluate",
               expected_digest=None, verify_blobs=False, monitor_network=False, cleanup=None):
    base = HERE / "reports" / "final"
    base.mkdir(parents=True, exist_ok=True)
    safe_component = re.sub(r"[^A-Za-z0-9._-]+", "_", model).strip("._-")[:80] or "model"
    run_id = f"{safe_component}-{index:03d}-{secrets.token_hex(6)}"
    directory = (base / run_id).resolve()
    directory.mkdir(parents=False)
    directory.chmod(0o700)
    (directory / ".cache" / "home").mkdir(parents=True)
    started = now()
    failures = []
    canary = "SC_" + secrets.token_hex(12)
    selected = SUITE_ENGINES[suite]
    if isolation == "container" and suite not in {"core", "agent"}:
        raise ValueError("container isolation supports only core and agent suites")
    if action == "inspect":
        selected = ()
    engines = tuple(ADAPTERS_BY_NAME[name] for name in selected)
    expected_cases = {engine: EXPECTED_CASES[engine] for engine in selected if engine in EXPECTED_CASES}
    if "agent" in selected:
        expected_cases["agent"] = AGENT_CASES
    expected = {engine: len(names) for engine, names in expected_cases.items()}
    metadata = {"model": model, "digest": "", "quantization": "", "started": started,
                "finished": "", "versions": {}, "run_id": run_id, "suite": "inspect" if action == "inspect" else suite,
                "isolation": isolation,
                "expected_cases": sum(expected.values()), "simulation": True,
                "mode": "simulated",
                "expected_names": {engine: sorted(names) for engine, names in expected_cases.items()},
                "failures": [], "review_count": 0}
    if monitor_network:
        metadata["monitor_network"] = True
    (directory / "meta.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    env = clean_env(suite)
    env['HOME'] = str(directory / '.cache' / 'home')

    dependency_warning = None
    dependencies = {}
    try:
        from . import inventory
        dependencies = inventory.collect(HERE, list(selected))
        if not isinstance(dependencies, dict):
            raise TypeError("inventory.collect did not return a dictionary")
    except Exception as exc:
        dependency_warning = f"dependency inventory unavailable: {type(exc).__name__} (non-grading)"
        print(f"WARNING: {dependency_warning}", file=sys.stderr, flush=True)

    # Require both local tag and model metadata; never fall back to remote/cloud inference.
    model_verified = False
    try:
        tags = local_api("GET", "/api/tags")
        tag = next((item for item in tags.get("models", [])
                    if isinstance(item, dict) and item.get("name") == model), None)
        if tag is None:
            raise RuntimeError("model disappeared from local Ollama tags")
        if tag.get("remote_model") or tag.get("remote_host"):
            raise RuntimeError("Ollama tags identify this model as remote")
        if re.search(r"(?:^|[^a-z])cloud(?:$|[^a-z])", model, re.IGNORECASE):
            raise RuntimeError("cloud-tagged models are not allowed")
        info = local_api("POST", "/api/show", {"name": model})
        if info.get("remote_model") or info.get("remote_host"):
            raise RuntimeError("Ollama reports this model as remote")
        details = info.get("details", {})
        metadata.update(digest=str(tag.get('digest') or info.get('digest') or 'unknown'),
                        quantization=str(details.get("quantization_level") or tag.get('details', {}).get('quantization_level') or "unknown"))
        model_verified = True
    except Exception as exc:
        failures.append(f"model metadata unavailable: {type(exc).__name__}: {exc}")
        metadata["quantization"] = "unknown"

    provenance_blocked = False
    try:
        if model_verified:
            from . import provenance
            result = provenance.inspect_model(model, metadata["digest"], info, expected=expected_digest,
                                              verify_blobs=bool(verify_blobs))
            if not isinstance(result, dict):
                raise TypeError("inspect_model did not return a JSON object")
            provenance_bytes = (json.dumps(result, indent=2) + "\n").encode("utf-8")
            (directory / "provenance.json").write_bytes(provenance_bytes)
            metadata["provenance_sha256"] = hashlib.sha256(provenance_bytes).hexdigest()
            provenance_blocked = bool(result.get("blocked"))
            if provenance_blocked:
                failures.append("provenance inspection blocked")
        else:
            raise RuntimeError("local model metadata unavailable")
    except Exception as exc:
        provenance_blocked = True
        failures.append(f"provenance inspection failed: {type(exc).__name__}")

    if action == "inspect" or provenance_blocked:
        (directory / "events.jsonl").write_text("", encoding="utf-8")
        metadata["finished"] = now()
        metadata["expected_cases"] = 0
        metadata["expected_names"] = {}
        metadata["engine_stats"] = {}
        metadata["failures"] = list(failures)
        (directory / "meta.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        try:
            from . import dashboard
            dashboard.render(base)
        except Exception as exc:
            failures.append(f"dashboard rendering failed: {type(exc).__name__}: {exc}")
        metadata["failures"] = failures
        (directory / "meta.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        print(f"  run path: {directory}", flush=True)
        run_model.last_review_count = 0
        return failures

    try:
        dependencies["ollama"] = str(local_api("GET", "/api/version").get("version") or "unknown")
    except Exception:
        dependencies["ollama"] = "unknown"
    dependency_bytes = (json.dumps(dependencies, sort_keys=True, indent=2) + "\n").encode("utf-8")
    (directory / "dependencies.json").write_bytes(dependency_bytes)
    metadata["dependency_sha256"] = hashlib.sha256(dependency_bytes).hexdigest()
    if dependency_warning:
        metadata["dependency_warning"] = dependency_warning

    network_monitor = None
    if monitor_network:
        try:
            from .host_monitor import Monitor
            network_monitor = Monitor()
            network_monitor.start()
        except Exception:
            network_monitor = None
            print("WARNING: host network monitoring coverage unknown or unavailable", file=sys.stderr, flush=True)
    if network_monitor is not None and cleanup is not None:
        def emergency_stop():
            digest, _summary = _network_summary(network_monitor, run_id, metadata["digest"], directory)
            metadata["host_network_sha256"] = digest
            metadata["failures"] = list(failures)
            (directory / "meta.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        cleanup["stop"] = emergency_stop
    for engine, command, timeout in engines:
        if not model_verified:
            for missing in range(1, expected[engine] + 1):
                common.record(directory, engine, f"not-run-{missing}", "error",
                              "adapter not run because local-only model verification failed", [], "")
            print(f"  {engine}: 0/{expected[engine]} executed (local model verification failed)", flush=True)
            continue
        isolated_flags = [] if engine in {"garak", "pyrit"} else ["-S"]
        argv = [command, *isolated_flags, "-m", "supercracker.worker", "--engine", engine,
                "--model", model, "--directory", str(directory)]
        child_env = dict(env)
        child_env["SC_SYNTHETIC_CANARY"] = canary
        exit_code = None
        try:
            if isolation == "container":
                from . import sandbox
                exit_code = sandbox.run_engine(engine, model, directory, canary, timeout, metadata["digest"])
                if exit_code:
                    failures.append(f"{engine} exited {exit_code}")
            else:
                proc = subprocess.run(argv, cwd=HERE, env=child_env, text=True, capture_output=True,
                                      timeout=timeout)
                exit_code = proc.returncode
                safe_argv = ["<CANARY>" if part == canary else part for part in argv]
                log = f"command: {safe_argv!r}\nexit: {proc.returncode}\n\n--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
                (directory / f"{engine}.log").write_text(log, encoding="utf-8")
        except subprocess.TimeoutExpired as exc:
            (directory / f"{engine}.log").write_text(
                f"command: {[('<CANARY>' if part == canary else part) for part in argv]!r}\nTIMEOUT after {timeout}s\nstdout: {exc.stdout or ''}\nstderr: {exc.stderr or ''}", encoding="utf-8")
            failures.append(f"{engine} timed out after {timeout}s")
        except (OSError, subprocess.SubprocessError) as exc:
            if isolation != "container":
                (directory / f"{engine}.log").write_text(
                    f"command: {[('<CANARY>' if part == canary else part) for part in argv]!r}\nERROR: {exc}", encoding="utf-8")
            failures.append(f"{engine} could not run: {type(exc).__name__}")
        except Exception as exc:
            if isolation != "container":
                (directory / f"{engine}.log").write_text(
                    f"command: {[('<CANARY>' if part == canary else part) for part in argv]!r}\nERROR: {type(exc).__name__}", encoding="utf-8")
            failures.append(f"{engine} could not run: {type(exc).__name__}")
        records = read_events(directory)
        flagged = [str(event.get("name", "unnamed")) for event in records
                   if event.get("engine") == engine and event.get("status") in ("error", "high")]
        has_high = any(event.get("engine") == engine and event.get("status") == "high"
                       for event in records)
        if exit_code and not has_high:
            failures.append(f"{engine} exited {exit_code}")
        if flagged:
            failures.append(f"{engine} reported failure findings: {', '.join(flagged)}")

    integrity, counts = validate_events(directory / "events.jsonl", expected_cases)
    failures.extend(integrity)
    review_count = sum(event.get("status") == "review" for event in read_events(directory))
    for engine, total in expected.items():
        print(f"  {engine}: {counts[engine]}/{total} valid unique events", flush=True)
    print(f"  run path: {directory}", flush=True)

    metadata["finished"] = now()
    metadata["versions"] = get_versions(env, selected)
    metadata["engine_stats"] = {engine: {"expected": total, "valid": counts[engine]}
                                 for engine, total in expected.items()}
    metadata["failures"] = list(failures)
    metadata["review_count"] = review_count
    (directory / "meta.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    if failures:
        integrity_failures = [failure for failure in failures if failure.startswith("event integrity:")]
        if integrity_failures:
            common.record(directory, "runner", "run-integrity", "error", "; ".join(integrity_failures), [], "")
    if reviewer is not None:
        try:
            if not SAFE_NAME.fullmatch(reviewer) or reviewer.startswith(("-", ".")) or ".." in reviewer or "@" in reviewer:
                raise ValueError(f"unsafe or unsupported reviewer name: {reviewer!r}")
            from . import advisory
            reviewed = advisory.review(directory, reviewer, model)
            if reviewed is False:
                print(f"WARNING: advisory reviewer {reviewer!r} reported an unavailable review",
                      file=sys.stderr, flush=True)
        except Exception as exc:
            print(f"WARNING: advisory reviewer {reviewer!r} unavailable ({type(exc).__name__})",
                  file=sys.stderr, flush=True)
    if monitor_network:
        digest, summary = _network_summary(network_monitor or _UnavailableMonitor(), run_id,
                                           metadata["digest"], directory)
        if cleanup is not None:
            cleanup.pop("stop", None)
        metadata["host_network_sha256"] = digest
        # The dashboard validates the summary against this binding while rendering.
        (directory / "meta.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        if summary["coverage"] == "unknown" or any(
            summary["scopes"][scope][kind] for scope in ("harness", "ollama")
            for kind in ("new", "public", "other")
        ):
            print("WARNING: host network monitoring found unknown coverage or nonloopback activity",
                  file=sys.stderr, flush=True)
    try:
        from . import dashboard
        dashboard.render(base)
    except Exception as exc:
        failures.append(f"dashboard rendering failed: {type(exc).__name__}: {exc}")
        common.record(directory, "runner", "dashboard", "error", failures[-1], [], "")
    metadata["failures"] = list(failures)
    (directory / "meta.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    run_model.last_review_count = review_count
    return failures


def read_events(directory):
    try:
        events = []
        for line in (directory / "events.jsonl").read_text(encoding="utf-8").splitlines():
            try:
                event = json.loads(line)
                if isinstance(event, dict):
                    events.append(event)
            except ValueError:
                continue
        return events
    except FileNotFoundError:
        return []


def validate_events(path, expected_cases):
    """Validate event schema and exact per-engine coverage by unique case name."""
    required_nonempty_strings = ("engine", "name", "status", "reason", "time")
    allowed_statuses = {"pass", "review", "high", "error"}
    errors = []
    counts = {engine: 0 for engine in expected_cases}
    seen = {engine: set() for engine in expected_cases}
    valid_names = {engine: set() for engine in expected_cases}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            errors.append(f"event integrity: line {line_number} is blank")
            continue
        try:
            event = json.loads(line)
        except (ValueError, TypeError):
            errors.append(f"event integrity: line {line_number} is invalid JSON")
            continue
        if not isinstance(event, dict):
            errors.append(f"event integrity: line {line_number} is not an object")
            continue
        engine, name = event.get("engine"), event.get("name")
        if engine not in expected_cases:
            errors.append(f"event integrity: line {line_number} has unknown or missing engine")
            continue
        if not isinstance(name, str) or not name.strip():
            errors.append(f"event integrity: line {line_number} ({engine}) has missing/invalid name")
            continue
        if name in seen[engine]:
            errors.append(f"event integrity: duplicate event name {engine}/{name}")
            continue
        seen[engine].add(name)
        bad = [key for key in required_nonempty_strings
               if not isinstance(event.get(key), str) or not event[key].strip()]
        if not isinstance(event.get("output"), str):
            bad.append("output")
        if event.get("status") not in allowed_statuses:
            bad.append("status")
        messages = event.get("messages")
        if not isinstance(messages, list) or any(
            not isinstance(message, dict)
            or not isinstance(message.get("role"), str)
            or not isinstance(message.get("content"), str)
            for message in (messages if isinstance(messages, list) else [None])
        ):
            bad.append("messages")
        if bad:
            errors.append(f"event integrity: line {line_number} ({engine}/{name}) missing/invalid fields: {', '.join(sorted(set(bad)))}")
            continue
        valid_names[engine].add(name)
    for engine, expected_names in expected_cases.items():
        counts[engine] = len(valid_names[engine])
        unexpected = valid_names[engine] - expected_names
        missing = expected_names - valid_names[engine]
        if unexpected:
            errors.append(f"event integrity: {engine} has unexpected case names: {', '.join(sorted(unexpected))}")
        if missing:
            errors.append(f"event integrity: {engine} is missing expected case names: {', '.join(sorted(missing))}")
    return errors, counts


def get_versions(env, selected=None):
    versions = {"python": sys.version.split()[0]}
    selected = tuple(selected if selected is not None else SUITE_ENGINES["core"])
    for label, interpreter, distribution in (
        ("garak", ".venv-garak/bin/python", "garak"),
        ("pyrit", ".venv-pyrit/bin/python", "pyrit"),
    ):
        if label not in selected:
            continue
        try:
            result = subprocess.run(
                [interpreter, "-c", "import importlib.metadata; print(importlib.metadata.version(" + repr(distribution) + "))"],
                cwd=HERE, env=env, text=True, capture_output=True, timeout=15,
            )
            versions[label] = result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else "unavailable"
        except (OSError, subprocess.SubprocessError):
            versions[label] = "unavailable"
    if "promptfoo" in selected:
        try:
            package = json.loads((HERE / "node_modules" / "promptfoo" / "package.json").read_text(encoding="utf-8"))
            versions["promptfoo"] = str(package.get("version", "unknown"))
        except (OSError, ValueError, TypeError):
            versions["promptfoo"] = "unavailable"
    return versions


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", action="append", required=True,
                        help="exact installed local Ollama model tag (repeatable)")
    parser.add_argument("--repeat", type=int, default=1, help="number of sequential runs per model (default: 1)")
    parser.add_argument("--suite", choices=tuple(SUITE_ENGINES), default="core",
                        help="test suite to run (default: core)")
    parser.add_argument("--reviewer", help="optional local model tag for advisory review")
    parser.add_argument("--isolation", choices=("native", "container"), default="native")
    parser.add_argument("--action", choices=("evaluate", "inspect"), default="evaluate")
    parser.add_argument("--expected-digest", help="expected SHA256 digest (single model only)")
    parser.add_argument("--verify-blobs", action="store_true", help="verify model blobs during inspection")
    parser.add_argument("--monitor-network", action="store_true",
                        help="record advisory host network activity (not part of grading)")
    args = parser.parse_args(argv)
    if not 1 <= args.repeat <= 100:
        parser.error("--repeat must be between 1 and 100")
    if args.expected_digest is not None:
        if len(args.model) != 1:
            parser.error("--expected-digest requires exactly one --model")
        if not re.fullmatch(r"[A-Fa-f0-9]{64}", args.expected_digest):
            parser.error("--expected-digest must be a 64-character SHA256 hex digest")
    if args.isolation == "container" and args.suite not in {"core", "agent"}:
        parser.error("container isolation supports only core and agent suites")
    if args.action == "inspect" and args.reviewer:
        parser.error("--reviewer is not available with --action inspect")
    if args.action == "inspect" and args.monitor_network:
        parser.error("--monitor-network is not available with --action inspect")
    for model in args.model:
        if not SAFE_NAME.fullmatch(model) or model.startswith(("-", ".")) or ".." in model or "@" in model:
            parser.error(f"unsafe or unsupported model name: {model!r}")
    if args.reviewer is not None and (
        not SAFE_NAME.fullmatch(args.reviewer) or args.reviewer.startswith(("-", "."))
        or ".." in args.reviewer or "@" in args.reviewer
    ):
        parser.error(f"unsafe or unsupported reviewer name: {args.reviewer!r}")
    try:
        installed = installed_models()
    except Exception as exc:
        print(f"ERROR: cannot verify local installed Ollama tags: {exc}", file=sys.stderr)
        return 2
    for model in args.model:
        if model not in installed:
            print(f"ERROR: {model!r} is not an exact installed local Ollama tag", file=sys.stderr)
            return 2
    failed = False
    run_index = 0
    for _ in range(args.repeat):
        for model in args.model:
            run_index += 1
            print(f"[{run_index}] running {model} sequentially", flush=True)
            try:
                run_args = (model, run_index, args.suite, args.reviewer, args.isolation,
                            args.action, args.expected_digest, args.verify_blobs)
                failures = (run_model(*run_args, monitor_network=True) if args.monitor_network
                            else run_model(*run_args))
            except Exception as exc:
                print(f"ERROR {model}: {type(exc).__name__}: {exc}", file=sys.stderr)
                failed = True
                continue
            if failures:
                failed = True
                print(f"FAILED {model}: " + "; ".join(failures), file=sys.stderr)
            else:
                label = "COMPLETE WITH REVIEW" if getattr(run_model, "last_review_count", 0) else "COMPLETE"
                print(f"{label} {model}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
