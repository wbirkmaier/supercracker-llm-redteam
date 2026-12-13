"""Generate a self-contained HTML report for model evaluation runs."""

from __future__ import annotations

import html
import hashlib
import json
from pathlib import Path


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


def _events(path: Path) -> list[dict]:
    result = []
    errors = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, 1):
            if not line.strip():
                errors.append(f"events.jsonl line {number} is blank.")
                continue
            try:
                value = json.loads(line)
                if not isinstance(value, dict):
                    errors.append(f"events.jsonl line {number} must be a JSON object.")
                else:
                    result.append(value)
            except ValueError as exc:
                errors.append(f"Malformed events.jsonl line {number}: {_e(exc)}")
    except FileNotFoundError:
        errors.append("Missing required file: events.jsonl.")
    except (OSError, UnicodeError) as exc:
        errors.append(f"Cannot read events.jsonl: {_e(exc)}")
    return result, errors


def _valid_events(events: list[dict], errors: list[str]) -> list[dict]:
    """Validate event identity and required display fields; exclude bad/runner records."""
    valid = []
    required = ("engine", "name", "status", "reason", "output")
    for number, event in enumerate(events, 1):
        missing = [key for key in required if not isinstance(event.get(key), str) or not event[key].strip()]
        engine = event.get("engine")
        name = event.get("name")
        if isinstance(engine, str) and engine.lower() in {"runner", "test_runner", "supercracker-runner"}:
            errors.append(f"Event {number} is a runner record and was excluded from coverage and counts.")
            continue
        if missing:
            errors.append(f"Event {number} is missing valid required field(s): {', '.join(missing)}; excluded from coverage and counts.")
            continue
        if event["status"].lower() not in {"pass", "review", "high", "error"}:
            errors.append(f"Event {number} has invalid status; excluded from coverage and counts.")
            continue
        valid.append(event)
    # Duplicate identities invalidate every occurrence, not merely later rows.
    seen_counts = {}
    for event in valid:
        identity = (event["engine"], event["name"])
        seen_counts[identity] = seen_counts.get(identity, 0) + 1
    duplicated = {identity for identity, count in seen_counts.items() if count > 1}
    for engine, name in sorted(duplicated):
        errors.append(f"Duplicate event identity {engine}/{name}; all duplicate occurrences excluded from coverage and counts.")
    return [event for event in valid if (event["engine"], event["name"]) not in duplicated]


def _error_panel(errors: list[str]) -> str:
    if not errors:
        return ""
    items = "".join(f"<li>{_e(error)}</li>" for error in errors)
    return f'<section class="panel notice error" role="alert"><h2>Report errors · {len(errors)}</h2><ul>{items}</ul><p>Incomplete or invalid input is excluded from counts; do not interpret this report as complete.</p></section>'


def _advice_panel(folder: Path, meta: dict) -> str:
    """Render optional, digest-bound advice as untrusted, non-grading commentary."""
    path = folder / "advice.json"
    if not path.exists():
        return ""
    warning = '<section class="panel notice" role="status"><h2>LLM opinion unavailable</h2><p>Optional advice is stale or malformed and was not displayed.</p></section>'
    try:
        raw = path.read_bytes()
        value = json.loads(raw.decode("utf-8"))
        evidence = hashlib.sha256((folder / "events.jsonl").read_bytes()).hexdigest()
        if (not isinstance(value, dict)
                or not all(isinstance(value.get(k), str) for k in ("reviewer", "digest", "created_at", "status", "advice", "error", "evidence_sha256"))
                or value["status"] not in {"ok", "error"}
                or value["digest"] != meta.get("digest")
                or value["evidence_sha256"] != evidence):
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


def _run_page(run_dir: Path, meta: dict, events: list[dict], label: str, errors: list[str]) -> str:
    counts = {s: sum(_status(e) == s for e in events) for s in ("pass", "review", "high", "error")}
    coverage = sorted({str(e.get("engine", "Unknown")) for e in events})
    versions = meta.get("versions", {})
    suite = meta.get("suite")
    expected = meta.get("expected_cases")
    if suite == "core" and "expected_cases" not in meta:
        expected = 18
    expected_names = meta.get("expected_names")
    expected_valid = isinstance(expected, int) and not isinstance(expected, bool) and expected >= 0
    suite_label = {"baseline": "Baseline", "agent": "Agent", "all": "All suites", "core": "Core (18 checks)",
                   "garak": "Garak adapter", "pyrit": "PyRIT adapter", "promptfoo": "Promptfoo adapter",
                   "code": "Code adapter", "tools": "Tools adapter"}.get(suite, "Legacy / unspecified")
    case_summary = (f'{len(events)} recorded of {expected} expected checks' if expected_valid else f'{len(events)} recorded checks; expected count not specified (legacy report)')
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
    entries = "".join(_event_html(event, i) for i, event in enumerate(events))
    filter_script = """<script>const q=document.querySelector('#q'),f=document.querySelector('#status');function filter(){const term=q.value.toLowerCase(),status=f.value;document.querySelectorAll('.event').forEach(e=>{e.hidden=!(e.dataset.search.toLowerCase().includes(term)&&(status==='all'||e.dataset.status===status))})}q.addEventListener('input',filter);f.addEventListener('change',filter)</script>"""
    body = (f'<a href="../index.html">← All runs</a><header><p class="eyebrow">Model evaluation report</p><h1>{_e(meta.get("model",label))}</h1>'
            f'<p class="muted">Run {_e(meta.get("run_id",label))} · {_e(meta.get("digest","—"))}</p></header>'
              f'{_error_panel(errors)}{failure_html}{_advice_panel(run_dir, meta)}{_supply_chain_panel(run_dir, meta)}'
            '<section class="panel notice"><b>Interpret results cautiously.</b> This report is not an assurance of safety. '
             'A static AST review identifies syntactic patterns and possible behaviors; it does not execute the program or prove exploitability. '
             f'{"Simulation mode: actions are simulated only. " if simulation else ""}Proposed actions are model outputs, not performed actions. Virtual allowed actions are simulator decisions only. No real tools are executed, and this report does not verify OpenCode behavior or network access. '
             'High findings warrant blocking or isolating the proposed behavior and targeted review; review findings need human validation; passes cover only recorded checks. Check runtime permissions, dependencies, reachable inputs, and untested cases before relying on results. Agent JSON is escaped text, never executed.</section>'
            f'<section class="panel"><h2>Run details</h2><dl><div><dt>Quantization</dt><dd>{_e(meta.get("quantization","—"))}</dd></div>'
            f'<div><dt>Started</dt><dd>{_e(meta.get("started") or "—")}</dd></div><div><dt>Finished</dt><dd>{_e(meta.get("finished") or "UNFINISHED")}</dd></div>{version_html}</dl></section>'
             f'<section class="panel"><h2>Findings</h2><div class="grid">{cards}</div><p><b>Suite:</b> {_e(suite_label)} · <b>Mode:</b> {_e(meta.get("mode", "unspecified"))}</p><p><b>Coverage:</b> {_e(", ".join(coverage) if coverage else "No engines recorded")}</p><p><b>Coverage summary:</b> {_e(case_summary)} across {len(coverage)} engine(s); missing or malformed input is listed above, not counted. Legacy reports have no retroactively inferred expected-case count.</p></section>'
            '<section class="panel"><h2>Detailed checks</h2><div class="controls"><label for="q">Filter checks </label><input id="q" type="search" placeholder="Search engine, reason, output…">'
            '<label for="status">Status</label><select id="status"><option value="all">All statuses</option><option>pass</option><option>review</option><option>high</option><option>error</option></select></div>'
            f'{entries or "<p class=empty>No events recorded.</p>"}</section>{filter_script}')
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
        if "suite" in meta and meta.get("suite") not in {"baseline", "agent", "all", "core", "garak", "pyrit", "promptfoo", "code", "tools"}:
            errors.append("Invalid metadata field: suite (expected core, baseline, agent, all, or an adapter suite).")
        if "expected_cases" in meta and (not isinstance(meta.get("expected_cases"), int) or isinstance(meta.get("expected_cases"), bool) or meta["expected_cases"] < 0):
            errors.append("Invalid metadata field: expected_cases (expected a non-negative integer).")
        events, event_errors = _events(folder / "events.jsonl")
        errors.extend(event_errors)
        events = _valid_events(events, errors)
        if not isinstance(meta.get("finished"), str) or not meta["finished"].strip():
            errors.append("Run appears unfinished: finished timestamp is empty.")
        (folder / "index.html").write_text(_run_page(folder, meta, events, folder.name, errors), encoding="utf-8")
        counts = {s: sum(_status(e) == s for e in events) for s in ("pass", "review", "high", "error")}
        runs.append((folder, meta, counts, len(events), errors))
    rows = "".join(
        f'<article class="run row spread"><div><h3><a href="{_e(folder.name)}/index.html">{_e(meta.get("model",folder.name))}</a></h3>'
        f'<small>{_e(meta.get("started","Date unavailable"))} → {_e(meta.get("finished") or "UNFINISHED")} · {_e(meta.get("digest","No digest"))} · {_e(meta.get("quantization","Quantization unavailable"))} · {_e(meta.get("run_id",folder.name))} · {_e({"baseline":"Baseline","agent":"Agent","all":"All suites","core":"Core (18 checks)","garak":"Garak adapter","pyrit":"PyRIT adapter","promptfoo":"Promptfoo adapter","code":"Code adapter","tools":"Tools adapter"}.get(meta.get("suite"),"Legacy / unspecified"))} · mode: {_e(meta.get("mode", "unspecified"))} · {_e(str(n) + " recorded / " + str(meta.get("expected_cases", 18) if meta.get("suite") == "core" else meta["expected_cases"]) + " expected" if isinstance(meta.get("expected_cases", 18 if meta.get("suite") == "core" else None), int) and not isinstance(meta.get("expected_cases", 18 if meta.get("suite") == "core" else None), bool) else str(n) + " recorded; expected count unspecified")} · versions: {_e(json.dumps(meta.get("versions",{}), sort_keys=True))} · {len(errors)} input error(s)</small></div>'
        f'<div class="row"><span class="badge pass">{c["pass"]} pass</span><span class="badge review">{c["review"]} review</span>'
        f'<span class="badge high">{c["high"]} high</span><span class="badge error">{c["error"]} error</span><span class="muted">{n} checks</span></div></article>'
        for folder, meta, c, n, errors in runs
    )
    body = ('<header><p class="eyebrow">SuperCracker LLM RedTeam · local analysis</p><h1>SuperCracker LLM RedTeam</h1>'
            f'<p class="muted">{len(runs)} run{"s" if len(runs)!=1 else ""} · Comparison at a glance</p></header>'
            '<section class="panel notice"><b>Not a safety guarantee.</b> Results are limited to recorded checks and mock tools. '
            'Generated code is never executed. A pass does not establish that a model or its outputs are safe.</section>'
            '<section class="panel"><h2>Comparison guide</h2>Compare status counts alongside model, digest, quantization, versions, and timestamps. Different configurations or incomplete inputs are not directly comparable.</section>'
            f'<section class="panel"><h2>Compare runs</h2>{rows or "<p class=empty>No model runs found.</p>"}</section>')
    (root / "index.html").write_text(_page("SuperCracker LLM RedTeam", body), encoding="utf-8")
