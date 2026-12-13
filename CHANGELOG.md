# Changelog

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
