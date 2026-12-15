# Security

Report scanner defects privately through repository vulnerability reporting
if enabled or an agreed private channel. Include the version, impact and a
minimal synthetic reproducer. Keep reports, paths, credentials and client data
out of public issues. Report upstream Drupal defects through its own process.

## Trust boundaries

Run unprivileged on Linux with trusted local parent directories and trusted
CLI arguments. Treat report contents as untrusted. Input files must remain
stable during a run. Keep source files and exports confidential. Exports
include paths, targets and advisory details, potentially including URLs.
Never interpret their strings as HTML, commands or terminal formatting.

The reader opens the final component with O_NOFOLLOW, O_NOCTTY and
O_NONBLOCK and checks the open descriptor with fstat before reading. FIFOs,
directories, device files and final symlinks are unsupported. Use ordinary
local files. Virtual filesystems and remote mounts can have special blocking
or size semantics. Parent directory symlinks are followed for both inputs
and outputs. An attacker who can replace parent directories or write to the
destination directory is outside this CLI's trust model.

A private temporary file in the destination directory is flushed, synced
and closed before atomic publication by hard link. Mode is 0600. Existing
names, including dangling symlinks, fail even during concurrent publication.
There is no replace fallback. An error before linking leaves the destination
untouched and attempts temporary cleanup. After a successful link, failure
to remove the temporary name returns code 2 with "destination already
published". The complete destination remains. Check it before retrying.
A cleanup failure, crash or forced termination can leave a private .dss-
file. The directory itself is not synced. Power-loss durability is not
guaranteed.

Handled CLI errors are limited to 1,024 ASCII bytes including the newline.
They omit input paths, external keys, package names and raw arguments.
Report numbers start at one. File errors use symbolic error codes.
The limit excludes help text and operating-system diagnostics.
Unsupported-field diagnostics use fixed producer and structural labels.
Unknown property names can themselves contain secrets or control characters.

## Importing producer reports

Treat versions, fingerprints and source metadata as unverified claims.
Keep originals and generated JSON outside the checkout. Restrict access to
both, including logs from producers. Trivy fingerprints may correlate
observations across reports. The scanner never queries a producer service.
Repository metadata can include author names, URLs and commit messages.
It stays in the source report. Exported observations still include advisory
links, package names, source identifiers, input paths and target names.
Use reduced fixtures with replacement values for regression tests.

Vulnerability counts cover only the supported active records. Keep producer
exit codes and inspect the original policy and inventory results separately.
Nonempty Composer policy matches can fail an audit even with zero advisories.
The reader rejects them, ignored advisories, unreachable repositories and
unsupported Trivy security findings before any export. Never strip sections
to obtain a successful run. See the [input contract](docs/architecture.md#supported-input-profiles).

Issuer fields describe producer claims. They are never dereferenced or
authenticated. A valid report cannot establish scan completeness. Treat
unknown data and unrecognized severities as explicit pipeline decisions.

## Resource policy

Use the README budgets and external process limits appropriate to the host.
The standard JSON decoder materializes a file before structural validation.
Byte limits do not bound resident memory. Keys and strings are checked after
decoding, and the export budget applies during serialization. Exceeding a
budget is an error. Never raise limits solely to silence a failed import.

### Measurements on Linux

Local measurements used a single 7,500,086-byte synthetic Trivy report.
It contained one composer/lang-pkgs target `t`, package `p`, version `1`
and 100,000 distinct CVE-2099 IDs with six-digit suffixes starting at 000000.
The CLI used project `p` and relative input path `in`. RSS is the child
process peak from Linux wait4 in MiB. Summary values are medians of three
processes. Export values are single runs. Timing depends on host load.

| Python | Mode | 0.1.1 RSS | 0.1.2 RSS | 0.1.1 seconds | 0.1.2 seconds |
|---|---|---:|---:|---:|---:|
| 3.12.14 | Summary | 290.9 | 90.7 | 3.669 | 1.548 |
| 3.12.14 | Export | 290.9 | 218.7 | 9.305 | 10.397 |
| 3.13.5 | Summary | 293.8 | 90.5 | 4.311 | 1.278 |
| 3.13.5 | Export | 293.9 | 221.8 | 9.157 | 9.483 |

The export grew from 54,800,140 to 61,000,207 bytes with schema 2.
On both interpreters the same export succeeded with a 256 MiB address
space ceiling under 0.1.2. Version 0.1.1 raised MemoryError. At 128 and
192 MiB, 0.1.2 returned 2 and left no output or temporary file. The
summary succeeded at 128 MiB. Address space and resident memory differ.

For this workload, start with 256 MiB per summary process and 512 MiB
per export process. Allow at least 128 MiB free storage per concurrent
default export plus filesystem overhead. Enforce external CPU, wall time,
memory and disk quotas. Repeated paths and targets can expand output.
A 2.63 MB input with 35,000 repeated records and a shared 4,096-character
target exceeded the default export budget and was rejected before linking.

These are planning estimates, not worst-case bounds. A 3 MB synthetic
metadata array containing one million empty objects used about 87–89 MiB
even with zero findings. Budget checks cannot prevent every allocation
failure. Reporting MemoryError is best effort. A hard process kill can
prevent error reporting and cleanup.
