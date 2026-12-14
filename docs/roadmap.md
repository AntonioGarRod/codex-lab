# Roadmap

## 0.1.3 targeted verification

The final review of `8f0e39af19149851aaedce87b81b6a546b3e3d8d` found
two issues. The candidate keeps JSON schema 2 and the same matching rules.

- **FINAL-001 fixed.** Four of the eleven placement cases previously
  succeeded while dropping a critical record. The reader now rejects
  direct `Packages` entries with `PkgName`, `InstalledVersion` and either
  `CVSS` or `CweIDs`. The CLI exits with code 2 before publication, including
  when a valid LOW finding is present. The other seven outcomes are unchanged.
  Run `python3.12 -B -m unittest -v tests.test_review -k test_inventory_`
  for the five new tests, including separate evidence and late failure cases.
- **FINAL-002 accepted operational risk.** Under a 192 MiB address space
  limit, CPython 3.12.14 sometimes printed a generator cleanup traceback
  containing an installation path during memory exhaustion. The reviewed
  runs exited with code 2 and left no export. Restrict access to stderr and
  enforce [external resource limits](../SECURITY.md#resource-policy).

CPython 3.12.14 and 3.13.5 each passed all 91 repository tests, the 22
original external checks and the eleven placement cases. Official Composer
and Trivy compatibility remains unverified. Check the
[current PR jobs](https://github.com/AntonioGarRod/codex-lab/pull/1/checks)
against the candidate commit during independent verification.

## 0.1.2 review history

The findings below refer to the second independent review of
`ebf6f2c6c0eb2b0271d900e1e250aa51210cad5f`. The 0.1.2 commit `8f0e39a`
passed all six GitHub Actions jobs for Python 3.12, 3.13 and 3.14 on
[push](https://github.com/AntonioGarRod/codex-lab/actions/runs/49153428836)
and [pull request](https://github.com/AntonioGarRod/codex-lab/actions/runs/49153433108).

| Finding | Change | Local evidence and remaining work |
|---|---|---|
| DSS-001 | Keep opaque Composer fields independent | All 36 pairs, equal IDs and transitive conflicts pass |
| DSS-002 | Validate abandoned packages and Trivy record boundaries | The original cases passed. FINAL-001 covers an additional case without an ID |
| DSS-003 | Qualify opaque keys with declared issuers | Same, different, missing and contradictory issuers tested. Issuer authenticity remains external |
| DSS-004 | Parse bounded decimals and emit exact JSON numbers | Exact large and tiny values round-trip. Out-of-profile numbers fail |
| DSS-005 | Normalize unknown scope values and count each unlocated observation | Unknown markers, ranges, known targets and raw evidence tested |
| DSS-006 | Report severity status and quality counts | Known severity survives missing, unknown and unrecognized labels |
| DSS-007 | Skip export materialization for summaries and release the union index early | [Memory measurements and limits](../SECURITY.md#resource-policy). Enforce host quotas |
| DSS-008 | Distinguish errors before and after the link | Injected faults and concurrent publication tested. Remove orphan temporary names only after inspection |
| DSS-009 | Redact diagnostics and cap handled errors at 1,024 bytes | Duplicate keys, malformed arguments and file errors tested |
| DSS-010 | Pin checkout v4 and setup-python v5 to full SHAs | Official tag targets and GitHub commit verification checked. Review pins before updating |
| DSS-011 | Run a Python 3.12, 3.13 and 3.14 CI matrix | 3.12.14 and 3.13.5 passed locally. All three versions passed in CI |

## Validation record

Both local interpreters ran the original 53 cases and the recovered
15 business and 7 filesystem checks. On 0.1.1 all 53 passed and five
independent checks failed. On 0.1.2 all 22 independent checks passed.
Of the unchanged 53 cases, 51 passed. Two assertions required migration
to schema 2 and redacted report positions. Both updated cases check the
new contracts. The 53 maintained cases and 33 review regressions pass.

Run `python3.12 -B -m unittest discover -v` and repeat with the other
interpreters. The repository regressions in `tests/test_review.py` cover
the independent cases alongside the existing test modules. They include
16 hash seeds and permutations, eight concurrent writers and fault injection.

### Reproducing the 22 independent checks

Run `python3.12 -B -m unittest -v tests.test_review` from the repository root.
The original 33 review tests include the 15 business and seven filesystem
cases. The standalone runners are external. The repository builds
synthetic inputs in the test methods using helpers in `tests/test_integrity.py`.
Eighteen cases retain their names. Four are covered by expanded cases.

| Independent case | Method in `tests.test_review.ReviewTests` |
|---|---|
| `test_unknown_range` | `test_unknowns_and_raw_evidence` |
| `test_conflict_alias_exact_buckets` | `test_transitive_veto` |
| `test_severity_and_raw` | `test_severity_quality` |
| `test_error_size` | `test_diagnostics` |

Some cases exercise the reader or publisher directly. To repeat the CLI
checks, use the same generated input with `--report demo INPUT --output OUT`
and a fresh output name each time. Depth 64 succeeds, 65 and 2,000 fail.
For the Unicode case, measure the file size including LF, repeat with
`--max-output-bytes` set to that size and compare bytes. One byte less or
a Description of 4,097 emoji must fail. For pre-link faults and hard-link
collisions, call `drupal_scanner.__main__.main` with these arguments inside
the test's patch context. Expect exit 2, unchanged existing files and no
new export or temporary file. The post-link case retains its complete export.

## Outstanding verification

- Independently verify the FINAL-001 fix and its inventory and license controls.
- Validate the documented profiles against authorized, sanitized producer
  examples before claiming compatibility with any official release.
- Measure deployment-specific memory and disk use with representative
  report shapes. Consider streaming only if those measurements justify it.
- Recheck the [schema migration](architecture.md#migration-from-schema-1)
  with consumers before deployment.
