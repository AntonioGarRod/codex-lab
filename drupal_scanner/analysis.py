"""Produce a canonical, versioned summary with per-target occurrences."""

import json
from dataclasses import fields

from .matching import components, tokens
from .models import Observation

LEVELS = ("critical", "high", "medium", "low", "unknown")
SCHEMA_VERSION = 1


def severity(value):
    label = (value or "").strip().lower()
    if label == "moderate":
        return "medium"
    return label if label in LEVELS else "unknown"


def evidence(row):
    data = {field.name: getattr(row, field.name) for field in fields(row)}
    data["details"] = json.loads(data.pop("details_json"))
    data["type"] = data.pop("trivy_type")
    data["class"] = data.pop("trivy_class")
    data["identifiers"] = list(row.identifiers)
    data["sources"] = [{"name": source.name, "remoteId": source.remote_id}
                       for source in row.sources]
    return data


def order_key(row: Observation):
    # Avoid copying potentially long shared project, path and target strings.
    return (row.project, row.ecosystem or "", row.package or "",
            row.installed_version or "", row.tool, row.path, row.target or "",
            row.trivy_class or "", row.trivy_type or "", row.identifiers,
            row.advisory_id or "", row.cve or "", row.severity or "",
            row.affected_versions or "", row.fixed_versions or "",
            tuple((s.name or "", s.remote_id or "") for s in row.sources),
            row.details_json)


def analyze(rows):
    ordered = sorted(rows, key=order_key)
    findings = []
    summary = dict.fromkeys(LEVELS, 0)
    occurrences = 0
    for group in components(ordered):
        first = group[0]
        level = min((severity(r.severity) for r in group), key=LEVELS.index)
        summary[level] += 1
        targets = sorted({r.target for r in group if r.target is not None})
        count = len(targets) + sum(r.target is None for r in group)
        occurrences += count
        aliases = sorted({token for row in group for token in tokens(row)})
        findings.append({
            "project": first.project,
            "ecosystem": first.ecosystem,
            "package": first.package,
            "installed_version": first.installed_version,
            "identifiers": sorted({value for _, value in aliases}),
            "identity": [{"namespace": ns, "value": v} for ns, v in aliases],
            "severity": level,
            "targets": targets,
            "occurrences": count,
            "observations": [evidence(r) for r in group],
        })
    return {"schema_version": SCHEMA_VERSION, "total": len(findings),
            "occurrences": occurrences, "summary": summary, "findings": findings}
