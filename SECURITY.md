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
There is no replace fallback. Handled pre-publication errors remove the
temporary file. A crash or forced termination can leave a private .dss- file.
The directory itself is not synced. Power-loss durability is not guaranteed.

## Resource policy

Use the README budgets and external process limits appropriate to the host.
The standard JSON decoder materializes a file before structural validation.
Byte limits do not bound resident memory. Keys and strings are checked after
decoding, and the export budget applies during serialization. Exceeding a
budget is an error. Never raise limits solely to silence a failed import.
