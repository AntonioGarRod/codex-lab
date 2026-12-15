# Development rules

- Write code, comments, fixtures and documentation in English. Use Python
  3.12+ on Linux, only the standard library and offline unittest.
- Keep repository tests offline with minimal synthetic or anonymized fixtures.
  Use authorized original reports only outside Git, with private temporary
  outputs. Never commit original reports, exports, credentials or project data.
  When reducing a project case, replace paths, URLs, names, versions, IDs,
  fingerprints and free text. Preserve relevant types, nulls and omissions.
  Never invoke producers or follow URLs embedded in reports.
- Reproduce each defect with a failing regression before changing behavior.
  Run `python3.12 -B -m unittest discover -v`, repeat on available supported
  interpreters and exercise both README examples with a fresh destination.
  Report failures, changed contracts and unverified checks explicitly.
- Keep format rules in readers, identity in matching, exact JSON number
  handling in json_values and atomic publication in export. Reject ambiguous
  structure. Keep raw evidence separate from semantic values.
- Preserve the origin and issuer of IDs. Partition by project, ecosystem,
  class, package and installed version before joining aliases. Check the
  decision tables in docs/architecture.md, including the 36 opaque ID pairs.
- Test permutations, hash seeds, numeric limits, unknown targets, severity
  quality, resource limits and failures on both sides of publication.
  Keep diagnostics bounded and free of untrusted data.
- Update the compatibility matrix, schema version and changelog for contract
  changes that require them. Distinguish upstream samples from actual runs.
  Compare raw and exported observation multiplicities, identifiers, packages,
  versions, severities and details individually and together. Reject unsupported
  policy results explicitly. Keep producer and section labels in diagnostics
  constant. Never infer a missing installed version from another report.
  Never relax validation or remove assertions to get a green build.
- Verify action revisions before pinning. Never guess a commit digest.
  Leave Git history, staging and remotes unchanged unless explicitly authorized.
