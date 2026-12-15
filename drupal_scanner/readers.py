"""Strict offline adapters for Composer Audit and Trivy JSON."""

import json
import os
import stat
from dataclasses import dataclass

from .json_values import decimal, encode, integer
from .models import Limits, Observation, Source, known


@dataclass
class Budget:
    """Shared limits and counts across all reports in one invocation."""

    limits: Limits = Limits()
    consumed: int = 0
    count: int = 0
    abandoned: int = 0
    licenses: int = 0
    secret_descriptors: int = 0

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


def check_keys(record, supported, context):
    # Context is a fixed label. Never echo user-controlled keys.
    if not record.keys() <= supported:
        raise ValueError(f"unsupported field in {context}")


COMPOSER_FIELDS = {"advisoryId", "cve", "sources", "installedVersion", "severity",
                   "affectedVersions", "fixedVersions", "packageName"}
COMPOSER_DETAILS = {"title", "reportedAt", "link", "composerRepository", "description"}
TRIVY_FIELDS = {"VulnerabilityID", "PkgName", "InstalledVersion", "Severity",
                "AffectedVersions", "FixedVersion"}
TRIVY_DETAILS = {
    "PkgID", "PkgPath", "PkgIdentifier", "Status", "Layer", "SeveritySource",
    "PrimaryURL", "DataSource", "Title", "Description", "References", "CVSS",
    "VendorSeverity", "CweIDs", "PublishedDate", "LastModifiedDate", "Custom",
    "VendorIDs", "VulnID", "PkgData", "Vulnerability", "VendorCVSS", "Fingerprint",
}


def details(item, normalized, extras, context):
    check_keys(item, normalized | extras, context)
    properties = {key: value for key, value in item.items() if key in extras}
    return "".join(encode(properties)) if properties else "{}"


def composer(data, project, path, budget=None):
    check_keys(data, {"advisories", "abandoned", "ignored-advisories", "filter",
                      "cooldown", "unreachable-repositories"}, "Composer root")
    # PHP serializes empty package maps as []. A populated map can independently
    # fail an audit, even when there are no active vulnerability advisories.
    for key in ("filter", "cooldown", "ignored-advisories"):
        section = data.get(key, [])
        if section == []:
            continue
        if not isinstance(section, dict):
            raise ValueError(f"invalid Composer {key} package map")
        if section:
            raise ValueError(f"unsupported nonempty Composer {key} section")
    if data.get("unreachable-repositories", []) != []:
        raise ValueError("unsupported Composer unreachable-repositories section")
    abandoned = data.get("abandoned", [])
    if isinstance(abandoned, dict):
        valid = not ({"advisoryId", "cve", "VulnerabilityID"} & abandoned.keys()) and all(
            name.strip() and (replacement is None or isinstance(replacement, str))
            for name, replacement in abandoned.items())
    else:
        valid = isinstance(abandoned, list) and all(
            isinstance(name, str) and name.strip() for name in abandoned)
    if not valid:
        raise ValueError("invalid Composer abandoned section")
    if budget is not None:
        budget.abandoned += len(abandoned)
    groups = data["advisories"]
    if groups == []:
        return
    if not isinstance(groups, dict):
        raise ValueError("invalid Composer advisories")
    for package, entries in groups.items():
        if not package.strip():
            raise ValueError("empty package name")
        for item in records(entries, "Composer advisories"):
            extra = details(item, COMPOSER_FIELDS, COMPOSER_DETAILS, "Composer advisory")
            title = field(item, "title")
            name = field(item, "packageName")
            if name and name != package:
                raise ValueError("conflicting Composer package names")
            advisory, cve = field(item, "advisoryId"), field(item, "cve")
            sources = []
            for source in records(item.get("sources", []), "sources"):
                check_keys(source, {"name", "remoteId"}, "Composer source")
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
                authority=field(item, "composerRepository"),
            )


def check_inventory(item, section):
    # Inspect record boundaries only. Free-form nested metadata may mention IDs.
    package_evidence = (section == "Packages" and "PkgName" in item
                        and "InstalledVersion" in item
                        and not item.keys().isdisjoint(("CVSS", "CweIDs", "Fingerprint", "Severity")))
    if ("VulnerabilityID" in item or "advisoryId" in item
            or item.get("Vulnerabilities") not in (None, [])
            or ("PkgName" in item and "FixedVersion" in item)
            or package_evidence):
        raise ValueError("misplaced vulnerability record in Trivy auxiliary section")


def trivy_metadata(info, context, text_keys, other_keys=()):
    if not isinstance(info, dict):
        raise ValueError(f"expected an object for {context}")
    check_keys(info, text_keys.union(other_keys), context)
    for key in text_keys & info.keys():
        if not isinstance(info[key], str) or not info[key].strip():
            raise ValueError(f"expected nonblank text in {context}")


def check_trivy_producer(info):
    trivy_metadata(info, "Trivy producer", {"Version"}, {"Server"})
    if "Server" not in info:
        return
    server = info["Server"]
    trivy_metadata(server, "Trivy server", {"Version"},
                   {"VulnerabilityDB", "JavaDB", "CheckBundle"})
    for key in ("VulnerabilityDB", "JavaDB"):
        db = server.get(key)
        if db is not None:
            trivy_metadata(db, "Trivy database", {"NextUpdate", "UpdatedAt", "DownloadedAt"},
                           {"Version"})
            if "Version" in db and (type(db["Version"]) is not int or db["Version"] < 0):
                raise ValueError("invalid Trivy database version")
    if server.get("CheckBundle") is not None:
        trivy_metadata(server["CheckBundle"], "Trivy check bundle", {"Digest", "DownloadedAt"})


def check_trivy_sections(result, budget):
    for key in ("Misconfigurations", "ExperimentalModifiedFindings", "CryptoFindings",
                "CryptoAssets"):
        if result.get(key) not in (None, []):
            raise ValueError(f"unsupported Trivy {key} section")
    for key in ("Packages", "Secrets", "Licenses", "CustomResources"):
        if result.get(key) is not None:
            for item in records(result[key], key):
                check_inventory(item, key)
                if key == "Licenses":
                    budget.licenses += 1
                elif key == "Secrets":
                    # Legacy descriptive metadata only. Never export secret matches.
                    if not item or not item.keys() <= {"Title", "Severity"}:
                        raise ValueError("unsupported Trivy Secrets findings")
                    for label in ("Title", "Severity"):
                        field(item, label)
                    budget.secret_descriptors += 1
    summary = result.get("MisconfSummary")
    if summary is not None:
        if not isinstance(summary, dict):
            raise ValueError("invalid Trivy MisconfSummary")
        check_inventory(summary, "MisconfSummary")
        check_keys(summary, {"Successes", "Failures"}, "Trivy MisconfSummary")
        if any(type(n) is not int or n < 0 for n in summary.values()):
            raise ValueError("invalid Trivy MisconfSummary counts")
        if summary.get("Failures"):
            raise ValueError("unsupported Trivy MisconfSummary failures")


def trivy(data, project, path, budget=None):
    budget = budget or Budget()
    check_keys(data, {"SchemaVersion", "Results", "ArtifactName", "ArtifactType",
                      "ArtifactID", "CreatedAt", "Metadata", "ReportID", "BOM", "Trivy"},
               "Trivy root")
    if "Trivy" in data:
        check_trivy_producer(data["Trivy"])
    if not isinstance(data.get("Metadata", {}), dict):
        raise ValueError("invalid Trivy Metadata")
    if data.get("BOM") is not None and not isinstance(data["BOM"], dict):
        raise ValueError("invalid Trivy BOM")
    for key in ("ArtifactName", "ArtifactType", "ArtifactID", "CreatedAt", "ReportID"):
        field(data, key)
    version = data.get("SchemaVersion", 2)
    if type(version) is not int or version != 2:
        raise ValueError("unsupported Trivy SchemaVersion")
    for result in records(data["Results"], "Results"):
        check_keys(result, {"Target", "Type", "Class", "Vulnerabilities", "Packages",
                            "Misconfigurations", "MisconfSummary", "Secrets", "Licenses",
                            "CustomResources", "ExperimentalModifiedFindings",
                            "CryptoFindings", "CryptoAssets"}, "Trivy result")
        target = field(result, "Target")
        kind = field(result, "Type")
        category = field(result, "Class")
        if category not in (None, "lang-pkgs", "os-pkgs"):
            raise ValueError("unsupported Trivy package class")
        check_trivy_sections(result, budget)
        entries = result.get("Vulnerabilities")
        if entries is None:
            if not (known(target) and known(kind) and category):
                raise ValueError("incomplete or unsupported Trivy result")
            continue
        for item in records(entries, "Vulnerabilities"):
            extra = details(item, TRIVY_FIELDS, TRIVY_DETAILS, "Trivy vulnerability")
            if "Fingerprint" in item and field(item, "Fingerprint") is None:
                raise ValueError("invalid Trivy vulnerability Fingerprint")
            provider = item.get("DataSource")
            if provider is not None and not isinstance(provider, dict):
                raise ValueError("invalid Trivy DataSource")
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
                authority=field(provider or {}, "ID"),
            )


READERS = {"advisories": composer, "Results": trivy}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("invalid JSON constant")


def read_report(project, path, budget=None):
    if not project.strip():
        raise ValueError("project cannot be blank")
    budget = budget or Budget()
    try:
        budget.validate(project)
        budget.validate(str(path))
        data = json.loads(budget.read(path), parse_constant=reject_constant,
                          parse_float=decimal, parse_int=integer,
                          object_pairs_hook=unique_object)
        budget.validate(data)
        matches = [reader for key, reader in READERS.items()
                   if isinstance(data, dict) and key in data]
        if not matches and isinstance(data, dict):
            if data.keys() & {"filter", "cooldown", "ignored-advisories", "abandoned"}:
                raise ValueError("missing Composer advisories section")
            if "Trivy" in data:
                raise ValueError("missing Trivy Results section")
        if len(matches) != 1:
            raise ValueError("unsupported or ambiguous report format")
        rows = []
        for row in matches[0](data, project, str(path), budget):
            budget.count += 1
            if budget.count > budget.limits.observations:
                raise ValueError("observation limit exceeded")
            rows.append(row)
        return rows
    except UnicodeError as error:
        raise ValueError("invalid Unicode in input") from error
    except RecursionError as error:
        raise ValueError("JSON depth limit exceeded") from error
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON at line {error.lineno}, column {error.colno}") from error
