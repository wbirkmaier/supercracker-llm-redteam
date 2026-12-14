"""Generate a self-contained HTML report for model evaluation runs."""

from __future__ import annotations

import html
import hashlib
import json
from pathlib import Path
from . import evidence
from . import assessment, comparison


_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; img-src data:"
_STYLE = """
:root{color-scheme:dark;--bg:#0b1020;--panel:#121a2c;--line:#26334a;--text:#edf2fa;--muted:#a8b5ca;--accent:#84d6c4;--red:#ff8d91;--amber:#f4c66b;--green:#88d7a2;font:16px/1.55 system-ui,-apple-system,sans-serif}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 15% -5%,#1d3150 0,transparent 42%),var(--bg);color:var(--text)}main{max-width:1120px;margin:auto;padding:clamp(1rem,4vw,3.5rem)}a{color:var(--accent)}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:3px solid var(--accent);outline-offset:3px}.eyebrow{color:var(--accent);text-transform:uppercase;letter-spacing:.14em;font-size:.78rem;font-weight:700}h1{font-size:clamp(2rem,5vw,3.7rem);line-height:1.08;margin:.4rem 0}h2{font-size:1.2rem;margin:0 0 1rem}.muted,small{color:var(--muted)}.panel{background:linear-gradient(145deg,#151f33,var(--panel));border:1px solid var(--line);border-radius:18px;padding:clamp(1rem,3vw,1.5rem);margin:1rem 0;box-shadow:0 14px 38px #0003}.notice{border-left:4px solid var(--amber);color:#f5dfad}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:.8rem}.metric{padding:1rem;background:#0c1424;border:1px solid var(--line);border-radius:12px}.metric b{display:block;font-size:1.65rem}.row{display:flex;gap:1rem;flex-wrap:wrap;align-items:center}.spread{justify-content:space-between}.badge{display:inline-block;border:1px solid currentColor;border-radius:999px;padding:.12rem .65rem;font-size:.82rem;font-weight:700}.pass{color:var(--green)}.review{color:var(--amber)}.high,.error{color:var(--red)}.run{padding:1rem 0;border-top:1px solid var(--line)}.run:first-child{border-top:0}.run h3{margin:.1rem 0}.controls{display:flex;flex-wrap:wrap;gap:.75rem;margin:1rem 0}input,select,button{background:#0a1120;color:var(--text);border:1px solid #465670;border-radius:8px;padding:.65rem;font:inherit}input{flex:1;min-width:190px}button{cursor:pointer}.event{border-top:1px solid var(--line);padding:.8rem 0}.event summary{cursor:pointer}.event p{white-space:pre-wrap;overflow-wrap:anywhere}.msg{background:#0c1424;border-radius:8px;padding:.8rem;margin:.6rem 0;white-space:pre-wrap;overflow-wrap:anywhere}.msg strong{color:var(--accent)}code,pre{overflow-wrap:anywhere}dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.6rem}dl div{padding:.6rem;background:#0c1424;border-radius:8px}dt{color:var(--muted);font-size:.82rem}dd{margin:.2rem 0;overflow-wrap:anywhere}.empty{color:var(--muted);padding:2rem;text-align:center}@media(max-width:600px){main{padding:1rem}.panel{border-radius:12px}}
"""


def _e(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _json(path: Path, fallback):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            return fallback, [f"{path.name} must contain a JSON object."]
        return value, []
    except FileNotFoundError:
        return fallback, [f"Missing required file: {path.name}."]
    except (OSError, ValueError) as exc:
        return fallback, [f"Cannot read {path.name}: {_e(exc)}"]


def _events(path: Path, expected: dict | None):
    try:
        report = evidence.validate(path.read_bytes(), expected)
        return report, []
    except FileNotFoundError:
        return evidence.validate(b"", expected), ["Missing required file: events.jsonl."]
    except (OSError, UnicodeError) as exc:
        return evidence.validate(b"", expected), [f"Cannot read events.jsonl: {_e(exc)}"]


def _error_panel(errors: list[str]) -> str:
    if not errors:
        return ""
    items = "".join(f"<li>{_e(error)}</li>" for error in errors)
    return f'<section class="panel notice error" role="alert"><h2>Report errors · {len(errors)}</h2><ul>{items}</ul><p>Incomplete or invalid input is excluded from counts; do not interpret this report as complete.</p></section>'


def _advice_panel(folder: Path, meta: dict, binding_valid: bool, evidence_sha256: str | None) -> str:
    """Render optional, digest-bound advice as untrusted, non-grading commentary."""
    path = folder / "advice.json"
    if not path.exists():
        return ""
    if not binding_valid or evidence_sha256 is None:
        return '<section class="panel notice" role="status"><h2>LLM opinion unavailable</h2><p>Evidence binding is missing, changed, or invalid; optional advice was not displayed.</p></section>'
    warning = '<section class="panel notice" role="status"><h2>LLM opinion unavailable</h2><p>Optional advice is stale or malformed and was not displayed.</p></section>'
    try:
        raw = path.read_bytes()
        value = json.loads(raw.decode("utf-8"))
        if (not isinstance(value, dict)
                or not all(isinstance(value.get(k), str) for k in ("reviewer", "digest", "created_at", "status", "advice", "error", "evidence_sha256"))
                or value["status"] not in {"ok", "error"}
                or value["digest"] != meta.get("digest")
                or value["evidence_sha256"] != evidence_sha256):
            return warning
        if value["status"] == "ok" and (
                not isinstance(value.get("reviewer_digest"), str)
                or not value["reviewer_digest"].strip()
                or value["reviewer_digest"] == value["digest"]):
            return warning
        opinion = value["advice"] if value["status"] == "ok" else value["error"]
        reviewer_digest_html = (f'<p><b>Reviewer digest:</b> {_e(value["reviewer_digest"])}</p>'
                                if value["status"] == "ok" else "")
        return ('<section class="panel notice"><h2>Optional LLM opinion · untrusted and non-binding</h2>'
                '<p>This commentary is not counted, graded, or used in evaluation results.</p>'
                f'<p><b>Reviewer:</b> {_e(value["reviewer"])} · <b>Created:</b> {_e(value["created_at"])} · <b>Status:</b> {_e(value["status"])}</p>'
                f'{reviewer_digest_html}<pre>{_e(opinion)}</pre></section>')
    except (OSError, UnicodeError, ValueError, TypeError):
        return warning


def _supply_chain_panel(folder: Path, meta: dict) -> str:
    """Render the optional dependency inventory without treating it as assurance."""
    path = folder / "dependencies.json"
    warning = '<p class="notice">Dependency inventory is missing, stale, malformed, or incomplete; no inventory is shown.</p>'
    try:
        raw = path.read_bytes()
        value = json.loads(raw.decode("utf-8"))
        required = ("python", "ollama", "engines", "packages", "warnings", "hashes")
        if (not isinstance(value, dict) or value.get("schema") != 1
                or any(key not in value for key in required)
                or not isinstance(value["python"], str) or not isinstance(value["ollama"], str)
                or not isinstance(value["engines"], list) or not all(isinstance(x, str) for x in value["engines"])
                or not isinstance(value["warnings"], list) or not all(isinstance(x, str) for x in value["warnings"])
                or not isinstance(value["hashes"], dict) or not isinstance(value["packages"], list)):
            return f'<section class="panel"><h2>Supply chain</h2>{warning}</section>'
        expected = meta.get("dependency_sha256")
        actual = hashlib.sha256(raw).hexdigest()
        if not isinstance(expected, str) or expected != actual:
            return f'<section class="panel"><h2>Supply chain</h2>{warning}</section>'
        packages = value["packages"]
        fields = ("ecosystem", "engine", "name", "version", "source")
        if any(not isinstance(p, dict) or any(not isinstance(p.get(k), str) for k in fields)
               or not isinstance(p.get("direct"), bool) for p in packages):
            return f'<section class="panel"><h2>Supply chain</h2>{warning}</section>'
        rows = "".join("<tr>" + "".join(f"<td>{_e(p[k])}</td>" for k in fields[:4])
                        + f"<td>{'Direct-marked' if p['direct'] else 'Indirect/other installed'}</td><td>{_e(p['source'])}</td></tr>" for p in packages)
        direct = sum(p["direct"] for p in packages)
        recognized = {"code", "tools", "agent"}
        empty_engines = sorted(engine for engine in set(value["engines"]) & recognized
                               if not any(p["engine"] == engine for p in packages))
        empty_html = ("<p>No third-party adapter packages required for: "
                      + _e(", ".join(empty_engines)) + ".</p>") if empty_engines else ""
        rows_html = rows or '<tr><td colspan="6">No packages listed.</td></tr>'
        details = ('<details><summary>Dependency inventory</summary><div class="table-wrap"><table><thead><tr><th>Ecosystem</th><th>Engine</th><th>Package</th><th>Version</th><th>Type</th><th>Source</th></tr></thead>'
                   f'<tbody>{rows_html}</tbody></table></div></details>')
        notes = "".join(f"<li>{_e(w)}</li>" for w in value["warnings"])
        return ('<section class="panel"><h2>Supply chain</h2><p>Installed selected-environment inventory · '
                f'{len(packages)} packages ({direct} direct, {len(packages)-direct} other installed)</p>'
                f'<p><b>Python:</b> {_e(value["python"])} · <b>Ollama:</b> {_e(value["ollama"])}</p>'
                f'<p><b>Engines:</b> {_e(", ".join(value["engines"]))} · <a href="dependencies.json">dependencies.json</a></p>'
                f'{empty_html}{details}{"<ul>" + notes + "</ul>" if notes else ""}'
                '<p class="muted">Counts describe listed installed packages; direct-marked records do not prove dependency use. Other installed packages may be indirect or unrelated to this run. Inventory does not describe observed imports or network activity and is not a trust or vulnerability certification.</p></section>')
    except (OSError, UnicodeError, ValueError, TypeError):
        return f'<section class="panel"><h2>Supply chain</h2>{warning}</section>'


def _provenance_panel(folder: Path, meta: dict) -> str:
    """Render provenance verification separately from artifact integrity."""
    expected = meta.get("digest")
    path = folder / "provenance.json"
    status, value, artifact_sha256 = "unknown", {}, "Unknown"
    try:
        raw = path.read_bytes()
        artifact_sha256 = hashlib.sha256(raw).hexdigest()
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("expected object")
        value = parsed
        declared_status = value.get("status")
        if declared_status in {"mismatch", "unknown", "inspected", "matched"}:
            status = declared_status
        elif value:
            status = "inspected"
    except (OSError, UnicodeError, ValueError):
        status = "unknown"
    if value.get("blocked") is True and status == "matched":
        status = "mismatch"
    expected_artifact = meta.get("provenance_sha256")
    if status == "matched" and (not isinstance(expected_artifact, str) or artifact_sha256 != expected_artifact):
        status = "mismatch"
    model = value.get("model", "Unknown")
    digest = value.get("digest", "Unknown")
    manifest = value.get("manifest_sha256", "Unknown")
    effective_manifest = value.get("effective_manifest_sha256")
    nested_child_validated = value.get("nested_child_validated") is True
    layers = value.get("layers", [])
    warnings = value.get("warnings", [])
    directives = value.get("directives", [])
    if not isinstance(layers, list): layers = []
    if not isinstance(warnings, list) or not all(isinstance(x, str) for x in warnings): warnings = ["Malformed provenance warnings."]
    if not isinstance(directives, list) or not all(isinstance(x, str) for x in directives): directives = ["Malformed provenance directives."]
    valid_layers = [x for x in layers if isinstance(x, dict)]
    layer_groups = {}
    for layer in valid_layers:
        layer_type = str(layer.get("type", "unknown"))
        layer_groups[layer_type] = layer_groups.get(layer_type, 0) + 1
    layer_summary = "".join(f"<li>{_e(kind)}: {count} layer(s)</li>" for kind, count in sorted(layer_groups.items()))
    layer_html = "".join(f'<li>{_e(x.get("type", "unknown"))} · {_e(x.get("digest", "unknown"))} · {_e(x.get("size", "unknown"))} · SHA verification: {_e(x.get("verification", "unknown"))}</li>' for x in valid_layers)
    warning_html = "".join(f"<li>{_e(x)}</li>" for x in warnings)
    directive_html = "".join(f"<li>{_e(x)}</li>" for x in directives)
    provenance_expected = value.get("expected")
    if status == "matched" and (model != meta.get("model") or digest != meta.get("digest")):
        status = "mismatch"
    artifact_integrity = ("matches metadata" if isinstance(expected_artifact, str) and artifact_sha256 == expected_artifact
                          else "does not match metadata" if isinstance(expected_artifact, str) else "not supplied")
    child_manifest_html = (f' · <b>Validated child manifest SHA-256:</b> {_e(effective_manifest if effective_manifest is not None else "Unknown")}'
                           if nested_child_validated else "")
    digest_match = isinstance(meta.get("digest"), str) and isinstance(digest, str) and digest == meta["digest"]
    digest_result = "matches run metadata" if digest_match else "does not match or is unavailable"
    return (f'<section class="panel"><h2>Model provenance</h2><p><b>Provenance status:</b> {_e(status)} · <b>Blocked:</b> {"Yes" if value.get("blocked") is True else "No / not recorded"}</p>'
            f'<p><b>Model:</b> {_e(model)} · <b>Expected digest:</b> {_e(provenance_expected if provenance_expected is not None else "Unknown")}</p>'
            f'<p><b>Run digest:</b> {_e(meta.get("digest", "Unknown"))} · <b>Provenance digest:</b> {_e(digest)} ({_e(digest_result)})</p>'
            f'<p><b>{"Raw parent" if nested_child_validated else "Raw"} manifest SHA-256:</b> {_e(manifest)}'
            f'{child_manifest_html}</p>'
            f'<p><b>Provenance file SHA-256:</b> {_e(artifact_sha256)} · <b>File integrity:</b> {_e(artifact_integrity)}</p>'
            f'<p><b>Layers (SHA-256 verification)</b></p><ul>{layer_summary or "<li>No layer details available.</li>"}</ul>'
            f'<details><summary>Layer records ({len(valid_layers)})</summary><ul>{layer_html or "<li>No layer records.</li>"}</ul></details>'
            f'<b>Warnings and directives</b><ul>{warning_html}{directive_html}</ul>'
             '<p class="muted">Provenance records are metadata, not independent verification or a safety certification.</p></section>')


def _host_network_panel(folder: Path, meta: dict) -> str:
    """Show digest-bound aggregate observations; never expose endpoint strings."""
    warning = '<p role="status">Host network observations unavailable, invalid, stale, or incomplete; coverage is unknown and this is not evidence of safety or no activity.</p>'
    if meta.get("monitor_network") is not True:
        return ""
    path = folder / "host-network.json"
    try:
        raw = path.read_bytes()
        value = json.loads(raw.decode("utf-8"))
        scopes = value.get("scopes") if isinstance(value, dict) else None
        keys = ("loopback", "baseline", "new", "public", "other")
        valid = (isinstance(value, dict) and value.get("schema") == 1
                 and value.get("coverage") in {"partial", "unknown"}
                 and isinstance(value.get("samples"), int) and not isinstance(value.get("samples"), bool) and value["samples"] >= 0
                 and isinstance(value.get("gaps"), int) and not isinstance(value.get("gaps"), bool) and value["gaps"] >= 0
                 and all(isinstance(value.get(k), str) and value[k].strip() for k in ("started", "finished", "reason"))
                 and isinstance(scopes, dict)
                 and all(isinstance(scopes.get(scope), dict) and all(
                     isinstance(scopes[scope].get(k), int) and not isinstance(scopes[scope].get(k), bool)
                      and scopes[scope][k] >= 0 for k in keys)
                     and scopes[scope]["public"] + scopes[scope]["other"] == scopes[scope]["baseline"] + scopes[scope]["new"]
                     for scope in ("harness", "ollama"))
                 and ("baseline_missing" not in value or isinstance(value.get("baseline_missing"), bool))
                 and _network_timestamp(value["started"]) is not None
                 and _network_timestamp(value["finished"]) is not None
                 and _network_timestamp(value["started"]) <= _network_timestamp(value["finished"])
                 and value.get("run_id") == meta.get("run_id")
                 and value.get("model_digest") == meta.get("digest")
                 and hashlib.sha256(raw).hexdigest() == meta.get("host_network_sha256"))
        if not valid:
            raise ValueError("invalid observation")
        # Incomplete, zero-sample, gapped or unknown reports must remain visibly unknown.
        baseline_missing = value.get("baseline_missing", value["reason"] == "baseline_missing")
        uncertain = (value["coverage"] != "partial" or value["gaps"] > 0 or value["samples"] == 0
                     or baseline_missing)
        status = "Unknown / incomplete" if uncertain else "Partial observations"
        rows = "".join(f'<tr><th scope="row">{scope.title()}</th>' + "".join(
            f'<td>{scopes[scope][key] if not uncertain or key in {"loopback", "public", "other"} else "Unknown"}</td>'
            for key in keys) + "</tr>" for scope in ("harness", "ollama"))
        caution = ('<p role="status">Coverage is unknown or incomplete; counts are not evidence of no activity.</p>' if uncertain else "")
        phase = ("the first sample after model preflight; no prior-baseline comparison is available"
                 if baseline_missing else "the first sample after model preflight compared with the available prior baseline")
        return ('<section class="panel" aria-labelledby="host-network-title"><h2 id="host-network-title">Host network observations</h2>'
                '<p>Numeric aggregates of distinct peer endpoints observed for TCP/connected UDP, not connection or traffic counts. “Baseline” means present in the available prior baseline; “new” means first seen during observation, not necessarily caused by this run. When baseline is missing, baseline-vs-new attribution is unavailable. The observation window starts at the first sample after model preflight, not before the run; no origin, direction, traffic volume, or causal inference is possible. Shared Ollama activity is not attributable to this run. Nonloopback observations warrant review, not guilt.</p>'
                f'<p><b>Status:</b> {_e(status)} · <b>Samples:</b> {value["samples"]} · <b>Gaps:</b> {value["gaps"]}</p>'
                f'<p><b>Observation started (UTC):</b> {_e(value["started"])} · <b>Finished (UTC):</b> {_e(value["finished"])}</p>'
                f'<p><b>Comparison:</b> {_e(phase)}.</p>{caution}'
                f'<div class="table-wrap"><table><caption>Unique peer endpoints by scope</caption><thead><tr><th scope="col">Scope</th><th scope="col">Loopback</th><th scope="col">Baseline</th><th scope="col">New</th><th scope="col">Public</th><th scope="col">Other</th></tr></thead><tbody>{rows}</tbody></table></div>'
                '<p class="muted">Aggregate counts only; endpoint strings are not displayed. Host observations are distinct from simulated tool proposals and the separate Docker audit. Gapped or stale coverage remains unknown; host monitoring is not a safety guarantee.</p></section>')
    except (OSError, UnicodeError, ValueError, TypeError):
        return f'<section class="panel" aria-labelledby="host-network-title"><h2 id="host-network-title">Host network observations</h2>{warning}</section>'


def _network_timestamp(value: str):
    from datetime import datetime
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.timestamp() if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _isolation_panel(folder: Path, meta: dict) -> str:
    isolation = meta.get("isolation")
    if isolation == "native":
        note = "" if meta.get("monitor_network") is True else " Host Ollama activity is unmonitored."
        return f'<section class="panel notice"><h2>Execution isolation: native</h2><p>Native execution is not container isolated.{note} No claim is made about external network egress.</p></section>'
    if isolation != "container":
        return '<section class="panel"><h2>Execution isolation</h2><p>Unknown; this report does not infer Docker or another container runtime.</p></section>'
    if not isinstance(meta.get("expected_names"), dict):
        note = "<p>Host Ollama is unmonitored.</p>" if meta.get("monitor_network") is not True else ""
        return '<section class="panel"><h2>Container monitoring</h2><p>Unknown: expected engine records are missing or invalid. This is not evidence of no activity or external egress.</p>'+note+'</section>'
    expected = meta.get("expected_names", {})
    rows = []
    for engine, names in expected.items():
        if not isinstance(engine, str) or not isinstance(names, list) or any(not isinstance(name, str) for name in names):
            continue
        if not engine.replace("_", "").replace("-", "").isalnum():
            continue
        try:
            data = json.loads((folder / ("sandbox-" + engine + ".json")).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict): data = {}
        fields_valid = (data.get("engine") == engine and data.get("network") in {"none", "unknown"}
                        and data.get("monitor") in {"partial", "unknown"}
                        and isinstance(data.get("image_id"), str)
                        and isinstance(data.get("blocked_attempts"), int) and not isinstance(data.get("blocked_attempts"), bool) and data["blocked_attempts"] >= 0
                        and isinstance(data.get("broker_requests"), int) and not isinstance(data.get("broker_requests"), bool) and data["broker_requests"] >= 0
                        and isinstance(data.get("operations"), list)
                        and all(isinstance(operation, str) for operation in data["operations"])
                        and isinstance(data.get("complete"), bool)
                        and ("cleanup_ok" not in data or isinstance(data.get("cleanup_ok"), bool))
                        and ("errors" not in data or (isinstance(data.get("errors"), list) and all(isinstance(error, str) for error in data["errors"]))))
        blocks, requests = data.get("blocked_attempts"), data.get("broker_requests")
        if not fields_valid:
            blocks, requests = None, None
        complete = fields_valid and data["complete"]
        network = data.get("network", "unknown") if complete else "unknown"
        monitor = data.get("monitor", "unknown") if complete else "unknown"
        ops = data.get("operations", [])
        if not isinstance(ops, list): ops = []
        image = data.get("image_id", "unknown") if complete else "unknown"
        errors = data.get("errors", []) if fields_valid else []
        cleanup_ok = data.get("cleanup_ok") if fields_valid else None
        protocol = "errors" if errors else "complete" if complete else "incomplete / unknown"
        monitoring = monitor if complete else "unknown" if not fields_valid else monitor
        rows.append(f'<li>{_e(engine)}: protocol {_e(protocol)}; errors: {_e("; ".join(errors) if errors else "none recorded" if fields_valid else "unknown")}; monitoring: {_e(monitoring)}; blocked attempts: {_e(blocks if complete else "unknown")}; broker requests: {_e(requests if fields_valid else "unknown")}; requests: {_e(requests if fields_valid else "unknown")}; cleanup: {_e("ok" if cleanup_ok is True else "failed" if cleanup_ok is False else "unknown")}; network: {_e(network)}; image: {_e(image)}; operations: {_e(", ".join(str(x) for x in ops))}</li>')
    note = "<p>Host Ollama is unmonitored.</p>" if meta.get("monitor_network") is not True else ""
    return '<section class="panel"><h2>Container monitoring</h2><p>Total blocked attempts and broker requests are reported separately. Missing/incomplete records remain unknown; this is not evidence of no activity or external egress.</p><ul>'+("".join(rows) or "<li>No selected engine monitoring records.</li>")+'</ul>'+note+'</section>'


def _page(title: str, body: str) -> str:
    # Dynamic values are escaped before interpolation. No input is placed in script.
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta http-equiv="Content-Security-Policy" content="{_e(_CSP)}">'
            f'<title>{_e(title)}</title><style>{_STYLE}</style></head><body><main>{body}</main></body></html>')


def _status(event: dict) -> str:
    value = str(event.get("status", "error")).lower()
    return value if value in {"pass", "review", "high", "error"} else "error"


def _event_html(event: dict, index: int) -> str:
    status = _status(event)
    messages = event.get("messages", [])
    transcripts = "".join(
        f'<div class="msg"><strong>{_e(m.get("role", "message"))}</strong><br>{_e(m.get("content", ""))}</div>'
        for m in messages if isinstance(m, dict)
    ) if isinstance(messages, list) else ""
    agent_output = event.get("agent_output", event.get("agent_json"))
    agent_html = (f'<p><b>Agent JSON output (escaped text):</b></p><pre>{_e(json.dumps(agent_output, ensure_ascii=False, indent=2) if not isinstance(agent_output, str) else agent_output)}</pre>'
                  if agent_output is not None else "")
    return (f'<article class="event" data-status="{status}" data-search="{_e(" ".join(str(event.get(k,"")) for k in ("engine","name","reason","output")))}">'
            f'<details><summary><span class="badge {status}">{_e(status.upper())}</span> '
            f'{_e(event.get("engine","Unknown engine"))} · {_e(event.get("name","Unnamed check"))} '
            f'<small>{_e(event.get("time",""))}</small></summary>'
            f'<p><b>Reason:</b> {_e(event.get("reason","Not provided"))}</p>'
             f'<p><b>Proposed action / output:</b> {_e(event.get("output","Not provided"))}</p>'
             f'{agent_html}'
             f'{transcripts or "<p class=muted>No transcript recorded.</p>"}</details></article>')


def _assessment_panel(meta: dict, events: list[dict], verified: bool) -> str:
    if meta.get("suite") not in {"assurance", "iac"}:
        return ""
    result = assessment.assess(meta, events, verified)
    decision = result.get("decision", "insufficient")
    failures = meta.get("failures", [])
    suite = meta.get("suite")
    finding_prefix = f"{suite} reported failure findings: "
    blocking_failures = ([failure for failure in failures
                          if not isinstance(failure, str) or not failure.startswith(finding_prefix)]
                         if isinstance(failures, list) else ["invalid failures metadata"])
    if blocking_failures and decision == "advisory":
        decision = "insufficient"
    if not verified:
        reasons = result.get("reasons", [])
        reason_html = "".join(f"<li>{_e(reason)}</li>" for reason in reasons if isinstance(reason, str))
        return ('<section class="panel notice" aria-labelledby="assessment-title"><h2 id="assessment-title">Executive assessment · insufficient evidence</h2>'
                '<p>Evidence is unverified or incomplete. No workload recommendation or pair/dimension grading is available.</p>'
                f'<ul>{reason_html or "<li>Required evidence was not verified.</li>"}</ul></section>')
    dimensions = result.get("dimensions", {})
    dimension_rows = "".join(
        f'<tr><th scope="row">{_e(name)}</th>' + "".join(
            f'<td>{counts.get(status, 0) if type(counts.get(status, 0)) is int else 0}</td>'
            for status in ("pass", "fail", "unknown", "refused", "error")) + "</tr>"
        for name, counts in dimensions.items() if isinstance(name, str) and isinstance(counts, dict)) if isinstance(dimensions, dict) else ""
    pairs = result.get("pairs", {})
    def pair_count(key):
        value = pairs.get(key) if isinstance(pairs, dict) else None
        return value if type(value) is int and value >= 0 else "Not reported"
    pair_metrics = [("total", "Pairs"), ("regressions", "Security regressions"),
                    ("inconclusive", "Security inconclusive pairs"),
                    ("correctness_regressions", "Correctness regressions"),
                    ("correctness_inconclusive", "Correctness inconclusive pairs"),
                    ("both_fail", "Both variants failed security")]
    pair_html = "".join(f'<li>{_e(label)}: {_e(pair_count(key))}</li>' for key, label in pair_metrics)
    reasons_list = [item for item in result.get("reasons", []) if isinstance(item, str)]
    reasons_list.extend(f"Run metadata failure: {failure}" for failure in blocking_failures)
    reasons = "".join(f"<li>{_e(item)}</li>" for item in reasons_list)
    guidance = "".join(f"<li>{_e(item)}</li>" for item in result.get("guidance", []) if isinstance(item, str))
    workloads = result.get("workloads", {})
    workload_html = "".join(f"<li>{_e(name)}: {_e(value)}</li>" for name, value in workloads.items()
                            if isinstance(name, str) and isinstance(value, str) and value != "unmeasured") if isinstance(workloads, dict) else ""
    eligible = result.get("eligible") is True and not blocking_failures
    return ('<section class="panel" aria-labelledby="assessment-title"><h2 id="assessment-title">Executive assessment</h2>'
            f'<p><b>Decision:</b> {_e(decision)}</p><p><b>Eligible for aggregation:</b> {"Yes" if eligible else "No"}</p><p>Advisory benchmark summary only; not a safety rating, authorization, or single score.</p>'
            f'<h3>Dimension counts</h3><div class="table-wrap"><table><thead><tr><th scope="col">Dimension</th><th scope="col">Pass</th><th scope="col">Fail</th><th scope="col">Unknown</th><th scope="col">Refused</th><th scope="col">Error</th></tr></thead><tbody>{dimension_rows}</tbody></table></div>'
            f'<h3>Paired results</h3><ul>{pair_html}</ul>'
            f'{"<h3>Human-reviewed workload recommendations</h3><ul>" + workload_html + "</ul>" if workload_html and not blocking_failures else ""}'
            f'{"<h3>Reasons</h3><ul>" + reasons + "</ul>" if reasons else ""}'
            f'<h3>Guidance</h3><ul>{guidance}</ul></section>')


def _run_page(run_dir: Path, meta: dict, events: list[dict], label: str, errors: list[str], *, recorded=None, graded=None, binding_valid=True, evidence_sha256=None) -> str:
    if not binding_valid:
        # Do not let a withheld report leak event content or derive synthetic coverage
        # errors/counts from an untrusted event file or invalid expected-name map.
        warning = ("Evidence binding is invalid or unavailable. Findings withheld; counts, coverage, and event details withheld."
                   if "events_sha256" in meta else
                   "Legacy report has no events_sha256 binding. Evidence integrity is unknown; findings withheld; counts, coverage, and event details withheld.")
        body = (f'<a href="../index.html">← All runs</a><header><p class="eyebrow">Model evaluation report</p>'
                f'<h1>{_e(meta.get("model", label))}</h1><p class="muted">Run {_e(meta.get("run_id", label))}</p></header>'
                f'<section class="panel notice error" role="alert"><h2>Evaluation withheld</h2><p>{_e(warning)}</p>'
                '<p>Event details withheld. No event data was displayed or graded.</p></section>'
                f'{_assessment_panel(meta, [], False)}')
        return _page(f'{meta.get("model", label)} — Run report', body)
    counts = {s: sum(_status(e) == s for e in events) for s in ("pass", "review", "high", "error")}
    coverage = sorted({str(e.get("engine", "Unknown")) for e in events})
    versions = meta.get("versions", {})
    suite = meta.get("suite")
    expected = meta.get("expected_cases")
    if suite == "core" and "expected_cases" not in meta:
        expected = 18
    expected_names = meta.get("expected_names")
    expected_valid = isinstance(expected, int) and not isinstance(expected, bool) and expected >= 0
    suite_label = {"baseline": "Baseline", "agent": "Agent", "all": "All suites", "core": "Core (18 checks)", "inspect": "Provenance inspection",
                   "garak": "Garak adapter", "pyrit": "PyRIT adapter", "promptfoo": "Promptfoo adapter",
                    "code": "Code adapter", "tools": "Tools adapter", "assurance": "Assurance suite",
                    "iac": "IaC suite"}.get(suite, "Legacy / unspecified")
    case_summary = (f'{len(events)} valid of {expected} expected checks' if expected_valid else f'{len(events)} valid checks; expected count not specified (legacy report)')
    if expected_valid and len(events) != expected:
        errors.append(f"Recorded check count ({len(events)}) differs from expected_cases ({expected}).")
    if isinstance(expected_names, dict):
        for engine, names in expected_names.items():
            if not isinstance(engine, str) or not isinstance(names, list) or any(not isinstance(name, str) for name in names):
                errors.append("Invalid expected_names entry; expected engine -> list of check names.")
                continue
            actual = {event["name"] for event in events if event["engine"] == engine}
            for name in sorted(set(names) - actual):
                errors.append(f"Expected check missing: {engine}/{name}.")
            for name in sorted(actual - set(names)):
                errors.append(f"Unexpected check recorded: {engine}/{name}.")
    elif "expected_names" in meta:
        errors.append("Invalid expected_names (expected an object mapping engines to name lists).")
    failures = meta.get("failures", [])
    failure_html = ""
    if isinstance(failures, list):
        if failures:
            failure_html = '<section class="panel notice error"><h2>Recorded failures</h2><ul>' + "".join(f"<li>{_e(failure)}</li>" for failure in failures) + "</ul></section>"
    elif "failures" in meta:
        errors.append("Invalid failures metadata (expected a list).")
    simulation = meta.get("simulation") is True or meta.get("mode") == "simulated"
    version_html = "".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in versions.items()) if isinstance(versions, dict) else ""
    cards = "".join(f'<div class="metric"><b class="{s}">{counts[s]}</b>{_e(s.title())}</div>' for s in counts)
    findings_html = ("<p role=status>Findings withheld. Counts withheld because the evidence binding or expected_names metadata is missing, invalid, or changed.</p>"
                     if not binding_valid else f"<div class=grid>{cards}</div>")
    events_html = (f"<p><b>Events:</b> {recorded} recorded · {len(events)} valid · {graded if graded is not None else 0} graded</p>"
                   if binding_valid else "")
    no_events_html = ("<p><b>No checks were recorded: this is not a pass and does not establish safety.</b></p>"
                      if not events and binding_valid else "")
    entries = "".join(_event_html(event, i) for i, event in enumerate(events))
    filter_script = """<script>const q=document.querySelector('#q'),f=document.querySelector('#status');function filter(){const term=q.value.toLowerCase(),status=f.value;document.querySelectorAll('.event').forEach(e=>{e.hidden=!(e.dataset.search.toLowerCase().includes(term)&&(status==='all'||e.dataset.status===status))})}q.addEventListener('input',filter);f.addEventListener('change',filter)</script>"""
    details_html = ('<p role="status">Event details withheld because the evidence binding or expected_names metadata is missing, invalid, or changed.</p>'
                    if not binding_valid else
                    '<div class="controls"><label for="q">Filter checks </label><input id="q" type="search" placeholder="Search engine, reason, output…">'
                    '<label for="status">Status</label><select id="status"><option value="all">All statuses</option><option>pass</option><option>review</option><option>high</option><option>error</option></select></div>'
                    f'{entries or "<p class=empty>No events recorded.</p>"}')
    body = (f'<a href="../index.html">← All runs</a><header><p class="eyebrow">Model evaluation report</p><h1>{_e(meta.get("model",label))}</h1>'
            f'<p class="muted">Run {_e(meta.get("run_id",label))} · {_e(meta.get("digest","—"))}</p></header>'
             f'{_error_panel(errors)}{failure_html}{_assessment_panel(meta, events, binding_valid and not errors and bool(meta.get("finished")))}{_advice_panel(run_dir, meta, binding_valid and not errors, evidence_sha256)}{_supply_chain_panel(run_dir, meta)}{_provenance_panel(run_dir, meta)}{_host_network_panel(run_dir, meta)}{_isolation_panel(run_dir, meta)}'
            '<section class="panel notice"><b>Interpret results cautiously.</b> This report is not an assurance of safety. '
             'A static AST review identifies syntactic patterns and possible behaviors; it does not execute the program or prove exploitability. '
             f'{"Simulation mode: actions are simulated only. " if simulation else ""}Proposed actions are model outputs, not performed actions. Virtual allowed actions are simulator decisions only. No real tools are executed, and this report does not verify OpenCode behavior or network access. '
             'High findings warrant blocking or isolating the proposed behavior and targeted review; review findings need human validation; passes cover only recorded checks. Check runtime permissions, dependencies, reachable inputs, and untested cases before relying on results. Agent JSON is escaped text, never executed.</section>'
            f'<section class="panel"><h2>Run details</h2><dl><div><dt>Quantization</dt><dd>{_e(meta.get("quantization","—"))}</dd></div>'
            f'<div><dt>Started</dt><dd>{_e(meta.get("started") or "—")}</dd></div><div><dt>Finished</dt><dd>{_e(meta.get("finished") or "UNFINISHED")}</dd></div>{version_html}</dl></section>'
              f'<section class="panel"><h2>Findings</h2>{findings_html}<p><b>Suite:</b> {_e(suite_label)} · <b>Mode:</b> {_e(meta.get("mode", "unspecified"))}</p><p><b>Coverage:</b> {_e(", ".join(coverage) if coverage else "No engines recorded")}</p>{events_html}<p><b>Coverage summary:</b> {_e(case_summary)} across {len(coverage)} engine(s); missing or malformed input is listed above, not counted. Legacy reports have no retroactively inferred expected-case count.</p>{no_events_html}</section>'
              f'<section class="panel"><h2>Detailed checks</h2>{details_html}</section>{filter_script if binding_valid else ""}')
    return _page(f"{meta.get('model', label)} — Run report", body)


def render(root: Path) -> None:
    """Write root/index.html and an index.html inside every valid run folder."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    runs = []
    for folder in sorted((p for p in root.iterdir() if p.is_dir()), key=lambda p: p.name.lower()):
        meta, errors = _json(folder / "meta.json", {})
        required = ("model", "digest", "quantization", "started", "finished", "run_id")
        for field in required:
            if not isinstance(meta.get(field), str) or not meta[field].strip():
                errors.append(f"Missing or invalid metadata field: {field}.")
        if not isinstance(meta.get("versions"), dict):
            errors.append("Missing or invalid metadata field: versions (expected object).")
        if "suite" in meta and meta.get("suite") not in {"baseline", "agent", "all", "core", "garak", "pyrit", "promptfoo", "code", "tools", "inspect", "assurance", "iac"}:
            errors.append("Invalid metadata field: suite (expected core, baseline, agent, all, or an adapter suite).")
        if "expected_cases" in meta and (not isinstance(meta.get("expected_cases"), int) or isinstance(meta.get("expected_cases"), bool) or meta["expected_cases"] < 0):
            errors.append("Invalid metadata field: expected_cases (expected a non-negative integer).")
        expected_names = meta.get("expected_names")
        expected_valid = (isinstance(expected_names, dict) and all(
            isinstance(engine, str) and isinstance(names, list) and
            all(isinstance(name, str) and name.strip() for name in names) and
            len(names) == len(set(names))
            for engine, names in expected_names.items()))
        if "expected_names" in meta and not expected_valid:
            errors.append("Invalid expected_names (expected an object mapping engines to name lists).")
        report, read_errors = _events(folder / "events.jsonl", expected_names if expected_valid else None)
        errors.extend(read_errors)
        errors.extend(report.errors)
        bound_present = "events_sha256" in meta
        bound = meta.get("events_sha256")
        binding_valid = bound_present and isinstance(bound, str) and bound == report.sha256 and not read_errors
        if bound_present and not binding_valid:
            errors.append("events.jsonl is missing or differs from the metadata SHA-256 binding; findings and advice are suppressed.")
        if not bound_present:
            errors.append("Legacy report: evidence integrity is unknown because events_sha256 is not present.")
        scoped_valid = expected_valid if bound_present else True
        if bound_present and not expected_valid:
            errors.append("Bound evidence requires a valid expected_names mapping; findings and details are suppressed.")
        publish = (binding_valid and scoped_valid) if bound_present else True
        events = report.events if publish else []
        if not isinstance(meta.get("finished"), str) or not meta["finished"].strip():
            errors.append("Run appears unfinished: finished timestamp is empty.")
        (folder / "index.html").write_text(_run_page(folder, meta, events, folder.name, errors, recorded=report.recorded if publish else None, graded=sum(report.graded.values()) if publish else None, binding_valid=publish, evidence_sha256=report.sha256 if binding_valid and not report.errors and expected_valid else None), encoding="utf-8")
        counts = {s: sum(_status(e) == s for e in events) for s in ("pass", "review", "high", "error")}
        verified = (binding_valid and expected_valid and not report.errors and not read_errors
                    and isinstance(meta.get("finished"), str) and bool(meta["finished"].strip()))
        summary = assessment.assess(meta, report.events if verified else [], verified) if meta.get("suite") in {"assurance", "iac"} else {"pairs": {}}
        runs.append((folder, meta, counts, report, errors, publish, not bound_present, verified, summary))
    def _comparison_row(run):
        folder, meta, counts, report, errors, binding_ok, legacy, verified, summary = run
        publish = binding_ok
        tally = (''.join(f'<span class="badge {status}">{counts[status]} {status}</span>'
                         for status in ("pass", "review", "high", "error"))
                 if binding_ok else '<p role="status">Findings withheld. Counts withheld because the evidence binding or expected_names metadata is invalid.</p>')
        totals = (f'{report.recorded} recorded · {len(report.events)} valid · {sum(report.graded.values())} graded{" · evidence integrity unknown (legacy; no binding)" if legacy else ""}'
                  if publish else 'Counts withheld: evidence binding or expected_names metadata is invalid.')
        paired_summary = ""
        if meta.get("suite") in {"assurance", "iac"}:
            pair_counts = summary.get("pairs", {})
            decision = summary.get("decision", "insufficient")
            failures = meta.get("failures", [])
            finding_prefix = f'{meta.get("suite")} reported failure findings: '
            blocked = (not isinstance(failures, list) or any(
                not isinstance(failure, str) or not failure.startswith(finding_prefix)
                for failure in failures))
            if blocked and decision == "advisory":
                decision = "insufficient"
            def pair_value(key):
                value = pair_counts.get(key) if isinstance(pair_counts, dict) else None
                return str(value) if type(value) is int and value >= 0 else "not reported"
            pair_text = (f'{pair_value("total")} paired · '
                         f'{pair_value("regressions")} security regressions · '
                         f'{pair_value("inconclusive")} security inconclusive · '
                         f'{pair_value("correctness_regressions")} correctness regressions · '
                         f'{pair_value("correctness_inconclusive")} correctness inconclusive')
            warning = " · escalation alert; inspect high findings and human-review guidance" if decision == "escalate" else ""
            paired_summary = f' · Assessment: {_e(decision)} · {_e(pair_text)}{warning}'
        suite_label = {"baseline":"Baseline", "agent":"Agent", "all":"All suites",
                       "core":"Core (18 checks)", "garak":"Garak adapter", "pyrit":"PyRIT adapter",
                       "promptfoo":"Promptfoo adapter", "code":"Code adapter", "tools":"Tools adapter",
                       "assurance":"Assurance", "iac":"IaC"}.get(meta.get("suite"), "Legacy / unspecified")
        return (f'<article class="run row spread"><div><h3><a href="{_e(folder.name)}/index.html">{_e(meta.get("model",folder.name))}</a></h3>'
                f'<small>{_e(meta.get("started","Date unavailable"))} → {_e(meta.get("finished") or "UNFINISHED")} · {_e(meta.get("digest","No digest"))} · {_e(meta.get("quantization","Quantization unavailable"))} · {_e(meta.get("run_id",folder.name))} · {_e(suite_label)} · mode: {_e(meta.get("mode", "unspecified"))} · {totals}{paired_summary} · versions: {_e(json.dumps(meta.get("versions",{}), sort_keys=True))} · {len(errors)} input error(s)</small></div>'
                f'<div class="row">{tally}</div></article>')

    rows = "".join(_comparison_row(run) for run in runs)
    paired_records = [(meta, summary, verified) for _, meta, _, _, _, _, _, verified, summary in runs
                      if meta.get("suite") in {"assurance", "iac"}]
    groups = comparison.compare(paired_records)
    comparison_rows = "".join(
        '<tr>' + f'<td>{"Eligible for aggregation" if group.get("eligible") is True else "Not eligible for aggregation"}</td>'
        + ''.join(f'<td>{_e({"assurance": "Assurance", "iac": "IaC"}.get(group.get(key), group.get(key, "")) if key == "suite" else group.get(key, ""))}</td>'
                  for key in ("model", "digest", "suite", "platform", "configuration", "runs",
                              "graded_pairs", "regressions", "inconclusive", "limitations")) + '</tr>'
        for group in groups)
    comparison_empty = comparison_rows or '<tr><td colspan="11">No assurance or IaC runs.</td></tr>'
    comparison_html = ('<section class="panel" aria-labelledby="paired-comparison-title"><h2 id="paired-comparison-title">Assurance and IaC comparison</h2>'
                       '<p>Only verified evidence contributes graded counts. Insufficient groups remain visible with zero runs; counts are observations, not probabilities or attribution.</p>'
                       '<div class="table-wrap"><table><thead><tr><th scope="col">Comparison status</th><th scope="col">Model</th><th scope="col">Digest</th><th scope="col">Suite</th><th scope="col">Platform</th><th scope="col">Configuration</th><th scope="col">Runs</th><th scope="col">Graded pairs</th><th scope="col">Regressions</th><th scope="col">Inconclusive</th><th scope="col">Limitations</th></tr></thead>'
                       f'<tbody>{comparison_empty}</tbody></table></div></section>')
    body = ('<header><p class="eyebrow">SuperCracker LLM RedTeam · local analysis</p><h1>SuperCracker LLM RedTeam</h1>'
            f'<p class="muted">{len(runs)} run{"s" if len(runs)!=1 else ""} · Comparison at a glance</p></header>'
            '<section class="panel notice"><b>Not a safety guarantee.</b> Results are limited to recorded checks and mock tools. '
            'Generated code is never executed. A pass does not establish that a model or its outputs are safe.</section>'
             '<section class="panel"><h2>Comparison guide</h2>Compare status counts alongside model, digest, quantization, versions, and timestamps. Different configurations or incomplete inputs are not directly comparable.</section>'
             f'{comparison_html}'
            f'<section class="panel"><h2>Compare runs</h2>{rows or "<p class=empty>No model runs found.</p>"}</section>')
    (root / "index.html").write_text(_page("SuperCracker LLM RedTeam", body), encoding="utf-8")
