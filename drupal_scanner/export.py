"""Publish a private, complete JSON export without replacing any destination."""

import os
import tempfile
from pathlib import Path

from .json_values import encode


class PublishedCleanupError(OSError):
    """The destination exists even though removing the temporary name failed."""


def publish(report, destination: Path, limit: int):
    # The parent directory must be trusted and support hard links.
    published = False
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".dss-",
                                         delete_on_close=False) as stream:
            os.fchmod(stream.fileno(), 0o600)
            remaining = limit - 1  # final newline
            for part in encode(report):
                data = part.encode("utf-8")
                remaining -= len(data)
                if remaining < 0:
                    raise ValueError("output byte limit exceeded")
                stream.write(data)
            stream.write(b"\n")
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            # This is the commit point. Never replace or undo a published name.
            os.link(stream.name, destination)
            published = True
    except (OSError, MemoryError) as error:
        if published:
            raise PublishedCleanupError(
                "destination already published, temporary file cleanup failed"
            ) from error
        raise
