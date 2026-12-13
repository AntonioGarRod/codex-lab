# Drupal Security Scanner · codex-lab

Version 0.1.1 is a candidate for independent review. It processes existing
Composer Audit and Trivy JSON for Drupal projects offline. It neither runs
scanners nor looks up advisories.

## Installation

Use a local checkout, Linux, Python 3.12 and a trusted local filesystem with
hard-link support. Run from the repository root. No package installation,
network access or database is required.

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
```

Exit code 0 means processing succeeded, including when findings exist.
Code 2 reports invalid arguments, incompatible or invalid reports, exceeded
limits and ordinary file errors. Treat any nonzero exit as a failed run.
A zero count applies only to the supplied vulnerability data.

## Resource limits

| Option | Default | Scope |
|---|---:|---|
| --max-input-bytes | 16777216 | All input files combined, including repeats |
| --max-observations | 100000 | Before grouping, across all files |
| --max-field-length | 4096 | Unicode characters per JSON string or key, project and input path |
| --max-output-bytes | 134217728 | Exact UTF-8 export bytes including the final newline |

Limits take positive integers. A violation aborts processing without
truncating data. JSON depth is limited to 64 after decoding.

The optional export uses schema version 1. Count unique findings with
`total`, affected occurrences with `occurrences` and source records with
each finding's `observations`. Keep the original reports for auditing.
See [formats and identity](docs/architecture.md), [security](SECURITY.md)
and [migration notes](CHANGELOG.md).
