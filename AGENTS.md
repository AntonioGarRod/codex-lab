# Development rules

- Write code, comments, fixtures and documentation in English. Target Python
  3.12 on Linux, the standard library and offline unittest.
- Use synthetic input only. Never invoke scanners, fetch URLs or put private
  reports, exports, credentials or customer information in Git.
- Reproduce each defect with a failing regression before changing behavior.
  Run python3.12 -B -m unittest discover -v and the README CLI examples.
  Report failures, changed contracts and unverified checks explicitly.
- Reject ambiguous or unsupported structure. Preserve source evidence and
  unknowns. Separate uncertain matches. Treat project, ecosystem, class,
  package and installed version as boundaries before joining aliases.
- Keep format rules in readers, identity in matching and publication in export.
  Test shuffled inputs, invalid data, limits, races and failure cleanup.
- Update the compatibility matrix, schema version and changelog for contract
  changes. Never relax validation or remove assertions to get a green build.
- Verify action revisions before pinning. Never guess a commit digest.
  Leave Git history, staging and remotes unchanged unless explicitly authorized.
