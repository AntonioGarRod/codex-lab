# Development rules

- Write code, comments, fixtures and documentation in English. Use Python
  3.12+ on Linux, only the standard library and offline unittest.
- Use synthetic input only. Never invoke scanners, fetch URLs or put private
  reports, exports, credentials or customer information in Git.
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
  changes. Never relax validation or remove assertions to get a green build.
- Verify action revisions before pinning. Never guess a commit digest.
  Leave Git history, staging and remotes unchanged unless explicitly authorized.
