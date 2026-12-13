# Architecture and data contract

The CLI creates one Budget per invocation. Readers return immutable
Observations. Matching partitions evidence, analysis counts findings and
occurrences, and export publishes JSON only after all inputs pass. Python
3.12 and a local Linux filesystem are the reference environment.

## Compatibility matrix

All examples and regressions are synthetic. No upstream release or official
schema has been verified against live tools. An accepted shape does not
establish compatibility with every version that produces similar JSON.

| Family | Shape | Fixture evidence | Policy |
|---|---|---|---|
| Composer Audit | advisories object of package arrays | composer.json, integrity tests | Accept |
| Composer Audit | empty advisories array or object | scanner tests | Accept |
| Composer Audit | nonempty ignored-advisories, indexed object instead of array | synthetic probes | Reject |
| Trivy | SchemaVersion integer 2, Results array | trivy.json | Accept |
| Trivy | Results array without SchemaVersion | integrity tests | Accept as an unversioned shape |
| Trivy | empty Results or explicit empty Vulnerabilities | scanner and integrity tests | Accept |
| Trivy | absent or null Vulnerabilities with Target, Type and package Class | scanner and integrity tests | Accept as an empty package result |
| Trivy | unsupported explicit schema, array root, missing Results or incomplete result | synthetic regressions and probes | Reject |
| Other tools or future upstream versions | Unverified | None | No compatibility claim |

Exactly one recognized envelope is required. Reject duplicate keys at every
level, non-finite numbers, invalid UTF-8, surrogate escapes, unsupported
structural keys and type mismatches in normalized fields. Fail the complete
run on any invalid record. Ancillary metadata uses the allowlists in
readers.py. Extra accepted advisory fields survive in details as JSON values.
Their domain semantics are not validated. Non-vulnerability inventories,
abandoned packages and report metadata are outside the findings model.

Composer requires a package map with matching packageName if provided.
Each entry needs an advisory ID, CVE, source, affected range or title.
Source entries require a remoteId. Trivy entries require at least PkgName or
VulnerabilityID. Class, when present, must be lang-pkgs or os-pkgs. Other
scanner classes and nonempty modified findings require a different adapter.
Missing Type leaves the ecosystem unknown. Missing values stay null or empty
collections. A syntactically valid but incomplete upstream scan cannot be
detected from an otherwise valid empty envelope.

## Identity rules

1. Consider only observations with a usable package and ecosystem. Partition
   by exact project, ecosystem, package class, package and installed version
   before adding edges. Composer implies ecosystem composer and class
   lang-pkgs for matching. Trivy supplies Type and Class. Preserve the raw
   fields separately. An absent class is distinct from a known class.
2. Keep unknown versions separate from known versions. For unknown versions
   require identical affected range text, including absence. Compare versions
   literally. No SemVer evaluation, range inference or lockfile enrichment.
3. Full ASCII CVE, GHSA and PKSA patterns form distinct global namespaces.
   Normalize only those to uppercase. Opaque primary IDs are case-sensitive
   and tool-local. An opaque Composer cve has its own namespace. A named
   source's opaque remote ID can match only as the sole unambiguous fallback
   when no primary or global key exists. Preserve all sources. Ignore blank,
   dash, N/A, none, null and unknown placeholders as matching keys.
4. Within each scope, union observations sharing a token by size with path
   compression. If a candidate contains two different values from the same
   namespace, partition by exact token set. This conservative fallback can
   split valid multi-alias advisories. Never connect missing identities.
5. A target represents an occurrence within a finding. Count distinct known
   target strings once per finding. Count each observation without a target
   separately because co-location is unknown. Repeated evidence remains in
   observations. Target names are relative to the project snapshot.

## JSON schema version 1

| Field | Meaning |
|---|---|
| schema_version | Integer 1, independent of package version |
| total | Number of unique findings |
| occurrences | Sum of occurrence counts across findings |
| summary | Counts by critical, high, medium, low and unknown |
| findings | Canonically ordered array of grouped evidence |

Each finding has project, ecosystem, package, installed_version, identifiers,
identity, severity, targets, occurrences and observations. Use identity
(namespace and value pairs) for matching. Identifiers is a display list.
Raw source IDs, tool, input path, target, type, class, severity, affected and
fixed text, advisory_id, cve, sources and details remain in observations.
Moderate maps to medium. Highest known severity wins per finding.

Ordering includes all exported observation fields. JSON keys are sorted,
UTF-8 is compact and terminated with LF. Permuting identical report inputs
or vulnerability records leaves the bytes unchanged. Changing paths, project
names, multiplicity or order-sensitive arrays inside details changes evidence.
Keep original files for byte-level provenance. Export does not preserve raw
JSON formatting, original record positions or unmodeled report metadata.
