# Changelog

## 0.1.4 — Unreleased candidate

- Accept empty Composer Audit `filter` and `cooldown` package maps. Reject
  nonempty policy matches, ignored advisories and unreachable repositories.
- Validate Trivy client and server metadata. Preserve `Fingerprint` as
  observation evidence. Keep schema 2 and the existing identity rules.
- Reject unsupported security findings and additional misplaced records in
  package inventories before publication. Report ancillary metadata counts
  separately on the CLI.
- Identify the producer and structure for unsupported fields using fixed
  diagnostic labels. Keep the 1,024-byte error limit.
- Verify one project's Composer 2.11.3 (PHP 8.5.13) and Trivy 0.77.0 reports
  individually and together. Add reduced, anonymized regression inputs
  alongside synthetic cases and keep the original reports outside Git.

## 0.1.3 — Unreleased candidate

- Fix FINAL-001. Reject a Trivy `Packages` entry containing `PkgName`,
  `InstalledVersion` and either `CVSS` or `CweIDs` at the same level.
  The CLI exits with code 2 before publication, even when other findings
  are valid. Nested metadata and license severity remain supported.
- Keep JSON schema 2 and the existing identity rules.

## 0.1.2 — Unreleased candidate

- Preserve separate Composer advisoryId and cve identities. Qualify opaque
  identifiers with their declared issuer and split contradictory bridges.
- Check auxiliary sections for misplaced records. Preserve exact decimal
  evidence subject to precision, exponent and length limits.
- Normalize unknown markers for matching and target counts. Keep raw values
  and expose severity quality even when a group has a known severity.
- Reduce memory for summaries and exports. Bound diagnostics, identify
  inputs by position and distinguish cleanup failures after publication.
- Pin verified action commits and test Python 3.12, 3.13 and 3.14 in CI.
  Local validation covered 3.12.14 and 3.13.5. All six push and PR jobs passed.

### Breaking changes

JSON schema 2 adds nullable authority to identity tokens, authority and
severity_status to observations and severity_quality to the report. Source
fallback uses namespace `source` with a separate authority. Finding fields
may now be null for unknown markers. Counts may change. Rebuild historical
baselines from source reports. See the [migration guide](docs/architecture.md#migration-from-schema-1).

The CLI adds a severity quality line. Handled errors omit paths and use
one-based input positions. Code 2 after successful linking explicitly states
that the destination was published. Review stricter auxiliary and numeric
input profiles before upgrading.

## 0.1.1 — Unreleased candidate

- Reject duplicate JSON keys, partial reports and unsupported schema shapes.
  Reject final input symlinks, special files and repeated --output options.
- Introduce cumulative input and observation limits, field and export budgets,
  escaped diagnostics and private atomic publication on Linux.
- Restrict aliases by namespace, ecosystem, package class, version and
  conflicting evidence. Preserve unknown versions independently. The bundled
  two-report example changes from three findings to four.
- Introduce deterministic JSON schema 1 with occurrence counts, targets,
  namespaced identities and immutable source evidence. Migrate consumers of
  the unversioned JSON to use identity and observations for source aliases.
- Add adversarial tests, reference graph comparisons and a CI timeout.
  Action commit verification and remote CI execution remain pending.

## 0.1.0

- Initial offline Composer Audit and Trivy readers, grouping, summaries,
  JSON output, synthetic fixtures and unittest workflow.
