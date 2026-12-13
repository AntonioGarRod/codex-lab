"""Produce a canonical, versioned summary with per-target occurrences."""

import json
from decimal import Decimal

from .matching import components, tokens
from .models import Observation, known

LEVELS = ("critical", "high", "medium", "low", "unknown")
SCHEMA_VERSION = 2


def severity(value):
    label = (value or "").strip().lower()
    if label == "moderate":
        return "medium"
    return label if label in LEVELS else "unknown"


def severity_status(value):
    if value is None:
        return "missing"
    if known(value) is None:
        return "unknown"
    return "unrecognized" if severity(value) == "unknown" else "known"


def evidence(row: Observation):
    # Build the public fields once. Do not copy internal state into the report.
    return {
        "project": row.project, "tool": row.tool, "path": row.path,
        "package": row.package, "identifiers": list(row.identifiers),
        "installed_version": row.installed_version, "severity": row.severity,
        "severity_status": severity_status(row.severity),
        "affected_versions": row.affected_versions, "fixed_versions": row.fixed_versions,
        "target": row.target, "ecosystem": row.ecosystem,
        "type": row.trivy_type, "class": row.trivy_class,
        "advisory_id": row.advisory_id, "cve": row.cve, "authority": row.authority,
        "sources": [{"name": s.name, "remoteId": s.remote_id} for s in row.sources],
        "details": ({} if row.details_json == "{}"
                    else json.loads(row.details_json, parse_float=Decimal)),
    }


def order_key(row: Observation):
    # Avoid copying potentially long shared project, path and target strings.
    return (row.project, row.ecosystem or "", row.package or "",
            row.installed_version or "", row.tool, row.path, row.target or "",
            row.trivy_class or "", row.trivy_type or "", row.identifiers,
            row.advisory_id or "", row.cve or "", row.severity or "",
            row.affected_versions or "", row.fixed_versions or "",
            tuple((s.name or "", s.remote_id or "") for s in row.sources),
            row.authority or "", row.details_json)


def analyze(rows, *, include_findings=True):
    ordered = sorted(rows, key=order_key)
    summary = dict.fromkeys(LEVELS, 0)
    quality = dict.fromkeys(("missing", "unknown", "unrecognized"), 0)
    findings = []
    occurrences = 0
    for group in components(ordered):
        level = "unknown"
        targets = set()
        unlocated = 0
        for row in group:
            candidate = severity(row.severity)
            if candidate == "unknown":
                quality[severity_status(row.severity)] += 1
            if LEVELS.index(candidate) < LEVELS.index(level):
                level = candidate
            if known(row.target):
                targets.add(row.target)
            else:
                unlocated += 1
        summary[level] += 1
        count = len(targets) + unlocated
        occurrences += count
        if not include_findings:
            continue
        first = group[0]
        aliases = sorted({token for row in group for token in tokens(row)})
        findings.append({
            "project": first.project,
            "ecosystem": known(first.ecosystem),
            "package": known(first.package),
            "installed_version": known(first.installed_version),
            "identifiers": sorted({value for _, _, value in aliases}),
            "identity": [{"namespace": ns, "authority": issuer or None, "value": v}
                         for ns, issuer, v in aliases],
            "severity": level,
            "targets": sorted(targets),
            "occurrences": count,
            "observations": [evidence(r) for r in group],
        })
    report = {"schema_version": SCHEMA_VERSION, "total": sum(summary.values()),
              "occurrences": occurrences, "summary": summary, "severity_quality": quality}
    if include_findings:
        report["findings"] = findings
    return report
