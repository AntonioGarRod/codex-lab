# Drupal Security Scanner · codex-lab

Version 0.1.4 is a review candidate. It summarizes existing
Composer Audit and Trivy JSON for Drupal projects offline. It neither runs
scanners nor looks up advisories.

## Producer profiles

| Producer | Verified project input | Scope |
|---|---|---|
| Composer 2.11.3 on PHP 8.5.13 | Audit JSON with package-keyed advisory arrays | Nullable CVE and severity, multiple sources, empty abandoned, filter and cooldown sections |
| Trivy 0.77.0 | Schema 2 repository report with a Composer lock target | Client metadata, package inventory, installed and fixed versions, fingerprints and CVSS evidence |

Both reports from one Drupal project were processed separately and together.
All 238 vulnerability observations were preserved. The 90 shared package and
CVE pairs stayed separate because Composer omitted the installed version.
This count does not measure distinct CVEs. Other versions, modes and policy
results may differ. See the [verification record](docs/roadmap.md#014-compatibility-verification)
and [profile decisions](docs/architecture.md#supported-input-profiles).

## Installation

Use a local checkout, Linux, Python 3.12+ and a trusted local filesystem with
hard-link support. Run from the repository root. Only the standard library
is required. Local validation used CPython 3.12.14, 3.13.5 and 3.14.10.

```sh
python3.12 -B -m drupal_scanner --help
python3.12 -B -m unittest discover -v
```

## Usage

Repeat --report with a stable project name and a regular UTF-8 JSON file.
Use the same name for multiple reports of a single snapshot. Give separate
sites, environments and snapshots distinct project names. Choose a new
destination on each run.

```sh
python3.12 -B -m drupal_scanner --report demo tests/fixtures/composer.json \
  --report demo tests/fixtures/trivy.json --output results.json
python3.12 -B -m drupal_scanner --report alpha tests/fixtures/trivy.json \
  --report beta tests/fixtures/trivy.json
```

Both examples count four findings. In the first example, the shared CVE
has an unknown installed version in Composer and version 2.0.0 in Trivy.
They stay separate. The first summary reads

```text
Findings: 4 (4 observations)
Occurrences: 4
  critical   0
  high       1
  medium     1
  low        1
  unknown    1
Severity quality: missing=1 unknown=0 unrecognized=0
```

Exit code 0 means processing succeeded, including when findings exist.
Code 2 reports invalid arguments, incompatible or invalid reports, exceeded
limits and ordinary file errors. Treat any nonzero exit as a failed run.
A zero count applies only to the supplied vulnerability data. A cleanup
failure after publication returns 2 with "destination already published".
Check that file before retrying. Input errors identify the report by its
one-based position, keeping paths out of diagnostics.

The CLI also reports counts for nonempty abandonment, license and legacy
secret metadata outside the vulnerability totals and JSON export. Review
the original reports and producer exit statuses for policy decisions.
Nonempty Composer filter or cooldown results, ignored advisories, unreachable
repositories and unsupported Trivy security findings fail before publication.
Never remove sections from an input to make it pass.

## Consuming schema 2

Read `total` for findings, `occurrences` for affected locations and
`observations` for evidence. Inspect `severity_quality` even when
`summary.unknown` is zero. It counts missing, explicitly unknown and
unrecognized severities across observations. Apply your own pipeline policy.

Identity tokens now include an authority. Preserve the full namespace,
authority and value triple. Raw observations retain unknown markers.
Unknown targets each count separately. Accepted JSON numbers keep their
mathematical value. Use a decimal-aware parser for evidence.
Trivy fingerprints are retained in `observations[].details.Fingerprint`.
They do not change matching. The export remains at schema 2.

## Resource limits

| Option | Default | Scope |
|---|---:|---|
| --max-input-bytes | 16777216 | All input files combined, including repeats |
| --max-observations | 100000 | Before grouping, across all files |
| --max-field-length | 4096 | Unicode characters per JSON string or key, project and input path |
| --max-output-bytes | 134217728 | Exact UTF-8 export bytes including the final newline |

Limits take positive integers. A violation aborts processing without
truncating data. JSON depth is limited to 64 after decoding. Numbers are
limited to 100 digits of precision and exponents from -512 to 512.

For the measured 100,000-record workload, start with 256 MiB for summaries
or 512 MiB for exports and at least 128 MiB of free space per concurrent
default-size export. Profile your own input shapes and enforce process limits.
See [resource measurements](SECURITY.md#resource-policy) for the test scope.

Keep the original reports for auditing.
See [formats and identity](docs/architecture.md), [security](SECURITY.md)
and [migration notes](CHANGELOG.md).
