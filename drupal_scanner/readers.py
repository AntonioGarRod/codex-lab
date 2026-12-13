"""Strict offline adapters for Composer Audit and Trivy JSON."""

import json
import math
import os
import stat
from dataclasses import dataclass

from .models import Limits, Observation, Source


@dataclass
class Budget:
    """Shared across all reports in one invocation."""

    limits: Limits = Limits()
    consumed: int = 0
    count: int = 0

    def read(self, path):
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOCTTY
        descriptor = os.open(path, flags)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("input must be a regular file")
            if info.st_size > self.limits.input_bytes - self.consumed:
                raise ValueError("input byte limit exceeded")
            data = bytearray()
            while chunk := os.read(descriptor, 65536):
                self.consumed += len(chunk)
                if self.consumed > self.limits.input_bytes:
                    raise ValueError("input byte limit exceeded")
                data.extend(chunk)
        finally:
            os.close(descriptor)
        return data.decode("utf-8")

    def validate(self, value, depth=0):
        if depth > 64:
            raise ValueError("JSON depth limit exceeded")
        if isinstance(value, dict):
            for key, child in value.items():
                self.validate(key, depth + 1)
                self.validate(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                self.validate(child, depth + 1)
        elif isinstance(value, str):
            if len(value) > self.limits.field_length:
                raise ValueError("field length limit exceeded")
            value.encode("utf-8")  # Reject unpaired surrogate escapes.
        elif isinstance(value, float) and not math.isfinite(value):
            raise ValueError("non-finite JSON number")


def field(record, key):
    value = record.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"expected nonblank text for {key}")
    return value


def records(value, name):
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise ValueError(f"expected an array of objects for {name}")
    return value


def check_keys(record, supported):
    unknown = record.keys() - supported
    if unknown:
        raise ValueError(f"unsupported field {min(unknown)}")


COMPOSER_FIELDS = {"advisoryId", "cve", "sources", "installedVersion", "severity",
                   "affectedVersions", "fixedVersions", "packageName"}
COMPOSER_DETAILS = {"title", "reportedAt", "link", "composerRepository", "description"}
TRIVY_FIELDS = {"VulnerabilityID", "PkgName", "InstalledVersion", "Severity",
                "AffectedVersions", "FixedVersion"}
TRIVY_DETAILS = {
    "PkgID", "PkgPath", "PkgIdentifier", "Status", "Layer", "SeveritySource",
    "PrimaryURL", "DataSource", "Title", "Description", "References", "CVSS",
    "VendorSeverity", "CweIDs", "PublishedDate", "LastModifiedDate", "Custom",
    "VendorIDs", "VulnID", "PkgData", "Vulnerability", "VendorCVSS",
}


def details(item, normalized, extras):
    check_keys(item, normalized | extras)
    properties = {key: value for key, value in item.items() if key in extras}
    return json.dumps(properties, sort_keys=True, ensure_ascii=False)


def composer(data, project, path):
    check_keys(data, {"advisories", "abandoned", "ignored-advisories"})
    if data.get("ignored-advisories", []) not in ([], {}):
        raise ValueError("unsupported nonempty ignored-advisories")
    if not isinstance(data.get("abandoned", []), (list, dict)):
        raise ValueError("invalid Composer abandoned section")
    groups = data["advisories"]
    if groups == []:
        return
    if not isinstance(groups, dict):
        raise ValueError("invalid Composer advisories")
    for package, entries in groups.items():
        if not package.strip():
            raise ValueError("empty package name")
        for item in records(entries, package):
            extra = details(item, COMPOSER_FIELDS, COMPOSER_DETAILS)
            title = field(item, "title")
            name = field(item, "packageName")
            if name and name != package:
                raise ValueError("conflicting Composer package names")
            advisory, cve = field(item, "advisoryId"), field(item, "cve")
            sources = []
            for source in records(item.get("sources", []), "sources"):
                check_keys(source, {"name", "remoteId"})
                remote = field(source, "remoteId")
                if not remote:
                    raise ValueError("missing source remoteId")
                sources.append(Source(field(source, "name"), remote))
            affected = field(item, "affectedVersions")
            if not (advisory or cve or sources or affected or title):
                raise ValueError("incomplete Composer advisory")
            yield Observation(
                project, "composer", path, package,
                tuple(i for i in (advisory, cve) if i),
                installed_version=field(item, "installedVersion"),
                severity=field(item, "severity"), affected_versions=affected,
                fixed_versions=field(item, "fixedVersions"), ecosystem="composer",
                details_json=extra, sources=tuple(sorted(sources, key=repr)),
                advisory_id=advisory, cve=cve,
            )


def trivy(data, project, path):
    check_keys(data, {"SchemaVersion", "Results", "ArtifactName", "ArtifactType",
                      "ArtifactID", "CreatedAt", "Metadata", "ReportID", "BOM"})
    if not isinstance(data.get("Metadata", {}), dict):
        raise ValueError("invalid Trivy Metadata")
    for key in ("ArtifactName", "ArtifactType", "ArtifactID", "CreatedAt", "ReportID"):
        field(data, key)
    version = data.get("SchemaVersion", 2)
    if type(version) is not int or version != 2:
        raise ValueError("unsupported Trivy SchemaVersion")
    for result in records(data["Results"], "Results"):
        check_keys(result, {"Target", "Type", "Class", "Vulnerabilities", "Packages",
                            "Misconfigurations", "MisconfSummary", "Secrets", "Licenses",
                            "CustomResources", "ExperimentalModifiedFindings"})
        target = field(result, "Target")
        kind = field(result, "Type")
        category = field(result, "Class")
        if category not in (None, "lang-pkgs", "os-pkgs"):
            raise ValueError("unsupported Trivy package class")
        for key in ("Packages", "Misconfigurations", "Secrets", "Licenses", "CustomResources"):
            if result.get(key) is not None:
                records(result[key], key)
        if result.get("ExperimentalModifiedFindings") not in (None, []):
            raise ValueError("unsupported modified findings")
        entries = result.get("Vulnerabilities")
        if entries is None:
            if not (target and kind and category in {"lang-pkgs", "os-pkgs"}):
                raise ValueError("incomplete or unsupported Trivy result")
            continue
        for item in records(entries, "Vulnerabilities"):
            extra = details(item, TRIVY_FIELDS, TRIVY_DETAILS)
            identifier = field(item, "VulnerabilityID")
            package = field(item, "PkgName")
            if not (identifier or package):
                raise ValueError("missing vulnerability identifier and package")
            yield Observation(
                project, "trivy", path, package, (identifier,) if identifier else (),
                installed_version=field(item, "InstalledVersion"),
                severity=field(item, "Severity"),
                affected_versions=field(item, "AffectedVersions"),
                fixed_versions=field(item, "FixedVersion"),
                details_json=extra, target=target, ecosystem=kind,
                trivy_type=kind, trivy_class=category,
            )


READERS = {"advisories": composer, "Results": trivy}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def read_report(project, path, budget=None):
    if not project.strip():
        raise ValueError("project cannot be blank")
    budget = budget or Budget()
    try:
        budget.validate(project)
        budget.validate(str(path))
        data = json.loads(budget.read(path), parse_constant=reject_constant,
                          object_pairs_hook=unique_object)
        budget.validate(data)
        matches = [reader for key, reader in READERS.items()
                   if isinstance(data, dict) and key in data]
        if len(matches) != 1:
            raise ValueError("unsupported or ambiguous report format")
        rows = []
        for row in matches[0](data, project, str(path)):
            budget.count += 1
            if budget.count > budget.limits.observations:
                raise ValueError("observation limit exceeded")
            rows.append(row)
        return rows
    except (ValueError, RecursionError) as error:
        raise ValueError(f"{path}: {error}") from error
