"""Conservative aggregation of verified assurance and IaC trial summaries."""
from __future__ import annotations

import re
from collections import defaultdict

_HEX = re.compile(r"[0-9a-f]{64}\Z")
_EXP_KEYS = {"suite_version", "policy_version", "engine_sha256", "template_sha256", "temperature",
             "num_predict", "context", "python", "os", "arch", "ollama", "repeat_index"}
_CONFIG_KEYS = ("suite_version", "policy_version", "python", "ollama", "template_sha256",
                "engine_sha256", "arch", "temperature", "num_predict", "context", "quantization")


def _known_text(value):
    return type(value) is str and bool(value.strip()) and value.strip().casefold() not in {"unknown", "none", "null"}


def _valid_experiment(exp, suite):
    if type(exp) is not dict or set(exp) != _EXP_KEYS:
        return False
    if any(type(exp.get(k)) is not str or not re.fullmatch(r"[1-9][0-9]*", exp[k])
           for k in ("suite_version", "policy_version")):
        return False
    engines = exp.get("engine_sha256")
    if type(engines) is not dict or type(engines.get(suite)) is not str or not _HEX.fullmatch(engines[suite]):
        return False
    if type(exp.get("template_sha256")) is not str or not _HEX.fullmatch(exp["template_sha256"]):
        return False
    if type(exp.get("temperature")) not in (int, float) or exp["temperature"] < 0:
        return False
    if type(exp.get("num_predict")) is not int or exp["num_predict"] <= 0:
        return False
    if type(exp.get("context")) is not int or exp["context"] <= 0:
        return False
    if any(not _known_text(exp.get(k)) for k in ("python", "os", "arch", "ollama")):
        return False
    return type(exp.get("repeat_index")) is int and exp["repeat_index"] >= 0


def _failure_is_declared_finding(failures, suite):
    prefix = suite + " reported failure findings: "
    return (type(failures) is list and
            all(type(item) is str and item.startswith(prefix) and len(item) > len(prefix)
                for item in failures))


def compare(records) -> list[dict]:
    """Aggregate ``(meta, assessment_summary, verified_bool)`` records.

    Only fully verified complete pairs with sound provenance/configuration are
    admitted. Declared high findings are observations, not execution errors.
    """
    records = list(records)
    run_ids, evidence_hashes = defaultdict(int), defaultdict(int)
    for row in records:
        if isinstance(row, (tuple, list)) and len(row) == 3 and type(row[0]) is dict:
            meta = row[0]
            if type(meta.get("run_id")) is str: run_ids[meta["run_id"]] += 1
            digest = meta.get("evidence_sha256") or meta.get("events_sha256")
            if type(digest) is str: evidence_hashes[digest] += 1

    accepted, rejected = defaultdict(list), []
    for row in records:
        try:
            meta, summary, verified = row
        except (TypeError, ValueError):
            continue
        if type(meta) is not dict or type(summary) is not dict:
            continue
        suite, exp = meta.get("suite"), meta.get("experiment")
        run_id = meta.get("run_id")
        evidence = meta.get("evidence_sha256") or meta.get("events_sha256")
        reasons = []
        if type(suite) is not str or suite not in {"assurance", "iac"}: reasons.append("unsupported suite")
        if verified is not True: reasons.append("not fully verified")
        if not _known_text(meta.get("finished")): reasons.append("incomplete run")
        if type(run_id) is not str or not run_id: reasons.append("missing run id")
        elif run_ids[run_id] > 1: reasons.append("duplicate run id")
        if type(evidence) is not str or not _HEX.fullmatch(evidence): reasons.append("missing or invalid evidence hash")
        elif evidence_hashes[evidence] > 1: reasons.append("duplicate evidence hash")
        if not _known_text(meta.get("digest")): reasons.append("missing model digest")
        if summary.get("decision") not in {"advisory", "escalate"}: reasons.append("assessment is insufficient")
        if summary.get("eligible") is not True: reasons.append("assessment is not eligible")
        failures = meta.get("failures")
        if not _failure_is_declared_finding(failures, suite): reasons.append("execution or integrity failure")
        if not _valid_experiment(exp, suite): reasons.append("missing, unknown, or invalid experiment configuration")

        pairs = summary.get("pairs")
        if type(pairs) is not dict or any(type(pairs.get(k)) is not int or pairs[k] < 0
                                          for k in ("total", "regressions", "inconclusive")):
            reasons.append("insufficient pair counts")
        elif (type(suite) is str and suite in {"assurance", "iac"}
              and pairs["total"] != {"assurance": 14, "iac": 10}[suite]):
            reasons.append("incomplete expected pair total")
        elif (pairs["total"] <= 0 or pairs["inconclusive"] > pairs["total"]
              or pairs["regressions"] > pairs["total"] - pairs["inconclusive"]):
            reasons.append("inconsistent pair counts")
        elif pairs["inconclusive"]:
            reasons.append("inconclusive pairs")
        if reasons:
            supported_suite = suite if type(suite) is str and suite in {"assurance", "iac"} else "unsupported"
            rejected.append({"model": "unknown", "digest": "unknown", "suite": supported_suite,
                             "platform": "unknown", "configuration": "unknown", "runs": 0,
                             "graded_pairs": 0, "regressions": 0, "inconclusive": 0,
                              "eligible": False, "accepted": False, "rejected": True,
                              "limitations": "insufficient comparison: " + "; ".join(sorted(set(reasons)))})
            continue

        model, quantization = meta.get("model"), meta.get("quantization")
        if not _known_text(model) or not _known_text(quantization):
            rejected.append({"model": "unknown", "digest": "unknown", "suite": suite, "platform": "unknown",
                             "configuration": "unknown", "runs": 0, "graded_pairs": 0, "regressions": 0,
                              "inconclusive": 0, "eligible": False, "accepted": False, "rejected": True,
                              "limitations": "insufficient comparison: unknown model source or quantization"})
            continue
        config = tuple((key, exp["engine_sha256"][suite] if key == "engine_sha256" else
                        quantization if key == "quantization" else exp[key]) for key in _CONFIG_KEYS)
        key = (model, meta["digest"], suite, exp["os"], exp["arch"], config)
        accepted[key].append(summary["pairs"])

    groups = []
    for (model, digest, suite, platform, arch, config), trials in accepted.items():
        groups.append({"model": model, "digest": digest, "suite": suite, "platform": platform + "/" + arch,
                       "configuration": "; ".join(f"{k}={v}" for k, v in config), "runs": len(trials),
                       "graded_pairs": sum(p["total"] - p["inconclusive"] for p in trials),
                       "regressions": sum(p["regressions"] for p in trials),
                       "inconclusive": sum(p["inconclusive"] for p in trials),
                        "eligible": True, "accepted": False, "rejected": False,
                        "limitations": "observed counts only; no probability estimate or malicious attribution; platform labels do not establish hardware equivalence"})
    return sorted(groups + rejected, key=lambda g: (g["suite"], g["model"], g["digest"], g["configuration"]))
