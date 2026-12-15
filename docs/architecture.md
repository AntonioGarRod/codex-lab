# Architecture and data contract

The CLI shares one input budget across reports. Readers validate the whole
input and create frozen observations. Matching groups compatible evidence.
Analysis counts findings, occurrences and severity quality. Summary-only
runs skip building export dictionaries. The exporter publishes one complete
document after all inputs pass. No component fetches advisory data.

## Supported input profiles

The [verification record](roadmap.md#014-compatibility-verification)
distinguishes upstream test data, synthetic inputs and verified project reports.
Validation depends on the structure and types of the report. Version strings
do not bypass validation.

| Input | Accepted | Rejected |
|---|---|---|
| Envelope | One UTF-8 object with exactly one of `advisories` or `Results` | Duplicate keys at any depth, ambiguous roots, unknown structural keys, unpaired surrogates, non-finite numbers |
| Composer Audit | Required `advisories` package map of object arrays, empty map or empty array | Missing advisory scan, indexed objects in place of arrays, package name conflicts |
| Composer `filter`, `cooldown`, `ignored-advisories` | Omitted, `[]` or empty package map `{}` | Null, scalar, nonempty array or any populated map |
| Composer `unreachable-repositories` | Omitted or `[]` | Nonempty or malformed section |
| Composer advisory | At least one ID, source, affected range or title. Every source needs `remoteId` | Empty records, unknown keys, invalid normalized types |
| Composer `abandoned` | Array of nonblank package names or a map to replacement strings or null | Advisory arrays, object records or a map with reserved advisory ID keys |
| Trivy | `Results` array with integer `SchemaVersion` 2 or no version | Missing results, other explicit schema versions, unsupported classes |
| Trivy producer | Optional `Trivy` object with optional nonblank `Version` and optional `Server` object | Null objects, invalid versions or unexpected keys |
| Trivy result | Explicit vulnerability array, including empty. Absent or null array only with known target, type and package class | Incomplete implicit empty results, entries without both package and ID information |
| Trivy vulnerability | At least one of `PkgName`, `VulnerabilityID`. Optional `DataSource` object or null. Optional nonblank string `Fingerprint` | Non-object records, malformed text fields or provider IDs, explicit null fingerprint |
| Trivy inventories | Arrays of objects or null for Packages, Licenses and CustomResources | Direct vulnerability identifiers, nonempty embedded Vulnerabilities or PkgName with FixedVersion at a record boundary |
| Trivy `Packages` only | Ordinary inventory entries, including nested free-form metadata | Direct keys `PkgName`, `InstalledVersion` and any of `CVSS`, `CweIDs`, `Fingerprint` or `Severity` together |
| Trivy `Secrets` | Omitted, null, empty array or legacy descriptors limited to Title and Severity | Actual matches, rule IDs, code and other finding fields |
| Trivy Misconfigurations, ExperimentalModifiedFindings, CryptoFindings and CryptoAssets | Omitted, null or empty array | Populated or malformed sections |
| Other metadata | Metadata object, optional BOM and MisconfSummary objects or null | Invalid containers, unexpected summary fields, negative or noninteger counts, positive Failures |

Trivy package classes are `lang-pkgs` and `os-pkgs`. Missing class is
distinct from a known class. Normalized text is nonblank when supplied.
The field allowlists in `readers.py` specify the accepted extra fields.
Nested free-form metadata can mention identifiers. The reader does not
search arbitrary text or nested metadata for findings. An otherwise valid
empty report cannot prove that the producer completed a scan.

### Producer semantics

[Composer 2.11.3](https://github.com/composer/composer/blob/2.11.3/src/Composer/Advisory/Auditor.php#L119-L187)
can omit `advisories` when auditing is disabled. A missing section cannot
establish that a scan found zero advisories. PHP serializes an empty package
map as `[]`. The reader also accepts an empty object for that map.

- [Filter matches](https://github.com/composer/composer/blob/2.11.3/src/Composer/FilterList/FilterListEntry.php#L22-L75)
  group lists of package constraints by package, including malware and
  custom policy matches. The policy determines whether the audit fails.
- [Cooldown entries](https://github.com/composer/composer/blob/2.11.3/src/Composer/Advisory/CooldownAuditor.php#L43-L84)
  identify installed versions still within a configured waiting period.
  Entries include version, release date, remaining time and date source.
  Neither policy maps to an active vulnerability. Populated sections fail
  as a whole, including malformed entries. No policy verdict is inferred.
- [Full advisories](https://github.com/composer/composer/blob/2.11.3/src/Composer/Advisory/SecurityAdvisory.php#L24-L69)
  may have null CVE, link or severity. The reader never infers an installed
  version from the affected range.

[Trivy 0.77.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/types/report.go#L13-L40)
describes the client version separately from the input schema. Optional
[server information](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/types/version.go#L10-L31)
can contain a text version and nullable VulnerabilityDB, JavaDB or CheckBundle
objects. Database versions are nonnegative integers. Timestamps and digests
are checked as nonblank strings. Producer metadata stays in the source report.

The [vulnerability definition](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/types/vulnerability.go#L8-L35)
uses an optional fingerprint derived from artifact, target, package ID and
vulnerability ID. Preserve it in `details` without using it for matching.
Missing or null FixedVersion and Severity remain absent. Supplied blank
normalized strings remain invalid. A fingerprint alone cannot identify a
vulnerability. Unsupported fields produce a static error naming the producer
and structure without printing input keys or values.

The verified repository profile contains one `lang-pkgs` result of type
`composer`. Its `Packages` inventory describes dependencies. Only records in
`Vulnerabilities` create observations. Preserve vendor IDs, provider data,
CVSS v3 and v4 values, references and fingerprints in observation details
when supplied. An omitted `SeveritySource` or `CVSS` does not suppress a
record. Composer null severity counts as missing. Trivy `UNKNOWN` counts
as an explicit unknown. Preserve each producer's own rating.

Schema 2 covers vulnerabilities only. The CLI reports separate counts of
abandoned packages, licenses and legacy secret descriptors when present.
Python callers can pass a shared `Budget` to `read_report` for these counts.
Keep the originals for inventory and policy review. The reader rejects actual
[secret findings](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/fanal/types/secret.go#L10-L24)
and unsupported security results before publishing any file.

## Identity decisions

Partition by exact project, ecosystem, package class, package and semantic
installed version before joining aliases. Composer implies ecosystem
`composer` and class `lang-pkgs`. Trivy supplies Type and Class. With an
unknown installed version also require equal semantic affected ranges.
Known versions and ranges are literal strings. There is no SemVer inference.

| Evidence | Matching decision |
|---|---|
| Missing usable package or ecosystem, or no usable key | Keep the observation separate |
| Full ASCII CVE, GHSA or PKSA in an ID field or remote ID | Uppercase only the recognized ID. Use its global namespace with null authority |
| Opaque Composer advisoryId | Namespace `composer`, authority from composerRepository |
| Opaque Composer cve | Namespace `composer:cve`, authority from composerRepository, even if its text equals advisoryId |
| Opaque Trivy VulnerabilityID | Namespace `trivy`, authority from DataSource.ID |
| Missing authority | Null matches null within the same local namespace. A known issuer does not match an unspecified issuer |
| Named opaque remote ID | Namespace `source`, authority from source name. Use only a single distinct named fallback when no primary or global key exists |
| Contradictory candidate | Split by exact token set when any namespace has more than one (authority, value) pair |

Use exact, case-sensitive issuer and opaque ID strings. Only the declared
issuer fields participate. A display name, path or URL in another field
cannot establish an issuer. Producer declarations are not authenticated.
An unknown issuer still carries a collision risk within a tool.

Union-Find uses union by size and path compression. Sharing a token creates
a candidate edge within a partition. Check the entire connected component
for contradictions, including indirect bridges. Exact-set splitting can
separate genuine aliases when evidence conflicts. Keep all raw IDs, both
named Composer fields, provider metadata and sources in the observations.

## Unknown data and occurrences

A marker is `-`, `N/A`, `none`, `null` or `unknown`, tested after trimming
and ignoring case. Actual JSON null and omitted optional fields mean
absence. Blank supplied text is invalid. The rules below affect semantic
values only. Observations retain the producer's strings.

| Field | Decision for missing information or a marker |
|---|---|
| Project | Required nonblank CLI text. Always compare literally |
| Class | Accept the supported classes or absence. Reject other text |
| Package or ecosystem | No matching edges. Report null for the unknown finding field |
| Identifier, remote ID or source name | Cannot provide a matching key or named fallback |
| Provider | Use null authority |
| Installed version | Use null and compare normalized affected ranges |
| Affected range | Use null when comparing unknown versions |
| Fixed version | Preserve as evidence only |
| Target | Each such observation adds one occurrence and no target string |
| Known target | Count each distinct exact target once per finding, including across input paths |

For one finding with targets `a`, `a`, `b`, `N/A` and null, the five
observations represent four occurrences. Targets never join identities.

| Severity input | Observation status | Aggregation |
|---|---|---|
| Critical, high, medium, moderate, low | known | Trim, lowercase and map moderate to medium. Highest known severity wins |
| Omitted or JSON null | missing | Increment the missing observation count |
| Marker, including UNKNOWN | unknown | Increment the unknown observation count |
| Other nonblank text | unrecognized | Increment the unrecognized observation count |

A finding with no known severity counts once under `summary.unknown`.
Quality counts cover individual observations, even inside known findings.
For example, LOW and CRITCAL together produce one low finding and one
unrecognized severity. No correction of misspelled labels is attempted.

## Numeric evidence

| Input | Decision |
|---|---|
| JSON integer | Accept up to 100 digits excluding the sign, retain as an integer |
| Decimal or scientific token | Accept at most 128 characters and 100 coefficient digits, including trailing zeros. Parse exactly with Decimal |
| Explicit exponent and adjusted exponent | Require each to be between -512 and 512 inclusive. The adjusted exponent locates the leading significant digit, or the scale for zero |
| Non-finite or out-of-profile number anywhere in the input | Reject the entire invocation |
| Accepted number in details | Emit a JSON number of equal mathematical value, including 1e-400 and 9007199254740993.0 |

The representation can change. Consumers that need exact decimals should
read the export with `json.loads(raw, parse_float=Decimal)`. Python callers
of `analyze` may receive Decimal objects in details. Use the supplied
exporter for exact JSON serialization.

## JSON schema version 2

| Field | Meaning |
|---|---|
| schema_version | Integer 2, independent of the package version |
| total | Number of findings, equal to the sum of summary counts |
| occurrences | Sum across findings |
| summary | Finding counts by critical, high, medium, low and unknown |
| severity_quality | Observation counts for missing, unknown and unrecognized severities |
| findings | Canonically ordered groups with raw observations |

A finding includes project, ecosystem, package, installed_version, identifiers,
identity, severity, targets, occurrences and observations. Each identity has
namespace, authority and value. Identifiers is a display list. Observations
include tool, path, raw type and class, package, versions, identifiers,
advisory_id, cve, authority, sources, target, severity, severity_status and
details. Source class and affected range can distinguish groups with the
same displayed identifiers. Do not deduplicate the output a second time.

### Migration from schema 1

1. Dispatch on schema_version. Update identity consumers to use the triple
   including nullable authority. Named source IDs now use namespace
   `source` with the source name in authority.
2. Use semantic finding fields for counts and raw observations for audit.
   Recompute historical baselines from original inputs when comparing
   versions. Corrected collisions and markers can change counts.
3. Check severity_quality independently of summary. CLI output now includes
   an extra line. Use the JSON contract for automation.
4. Keep original input files. Export preserves accepted advisory values,
   not original numeric spelling, record positions or unmodeled inventories.

Canonical output uses compact UTF-8, sorted object keys and a final LF.
Changing report order, vulnerability order or the Python hash seed preserves
the bytes for the same paths and evidence. Project names, paths, multiplicity
and order-sensitive arrays inside details can change the export.
