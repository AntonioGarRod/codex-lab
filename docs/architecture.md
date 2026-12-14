# Architecture and data contract

The CLI shares one input budget across reports. Readers validate the whole
input and create frozen observations. Matching groups compatible evidence.
Analysis counts findings, occurrences and severity quality. Summary-only
runs skip building export dictionaries. The exporter publishes one complete
document after all inputs pass. No component fetches advisory data.

## Supported input profiles

These profiles describe synthetic fixtures and regressions. They do not
establish official compatibility with any Composer or Trivy release.

| Input | Accepted | Rejected |
|---|---|---|
| Envelope | One UTF-8 object with exactly one of `advisories` or `Results` | Duplicate keys at any depth, ambiguous roots, unknown structural keys, unpaired surrogates, non-finite numbers |
| Composer Audit | Package map of object arrays, empty map or empty array | Indexed objects in place of arrays, package name conflicts, nonempty `ignored-advisories` |
| Composer advisory | At least one ID, source, affected range or title. Every source needs `remoteId` | Empty records, unknown keys, invalid normalized types |
| Composer `abandoned` | Array of nonblank package names or a map to replacement strings or null | Advisory arrays, object records or a map with reserved advisory ID keys |
| Trivy | `Results` array with integer `SchemaVersion` 2 or no version | Other explicit schema versions, unsupported classes, nonempty modified findings |
| Trivy result | Explicit vulnerability array, including empty. Absent or null array only with known target, type and package class | Incomplete implicit empty results, entries without both package and ID information |
| Trivy vulnerability | At least one of `PkgName`, `VulnerabilityID`. Optional `DataSource` object or null | Non-object records, malformed text fields or provider IDs |
| Trivy inventories | Arrays of objects or null for Packages, Secrets, Misconfigurations, Licenses and CustomResources | Direct vulnerability identifiers, nonempty embedded Vulnerabilities or PkgName with FixedVersion at a record boundary |
| Trivy `Packages` only | Ordinary inventory entries, including nested free-form metadata | An entry with direct keys `PkgName`, `InstalledVersion` and either `CVSS` or `CweIDs`, even without `VulnerabilityID` |
| Other metadata | Metadata object, optional BOM and MisconfSummary objects or null | Invalid container types, misplaced records in MisconfSummary |

Trivy package classes are `lang-pkgs` and `os-pkgs`. Missing class is
distinct from a known class. Normalized text is nonblank when supplied.
The field allowlists in `readers.py` specify the accepted extra fields.
Nested free-form metadata can mention identifiers. The reader does not
search arbitrary text or nested metadata for findings. An otherwise valid
empty report cannot prove that the producer completed a scan.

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
