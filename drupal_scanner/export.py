"""Publish a private, complete JSON export without replacing any destination."""

import json
import os
import tempfile
from pathlib import Path


def publish(report, destination: Path, limit: int):
    # The parent directory must be trusted and support hard links. link() creates
    # a directory entry atomically and fails if anything already owns that name.
    with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".dss-",
                                     delete_on_close=False) as stream:
        os.fchmod(stream.fileno(), 0o600)
        encoder = json.JSONEncoder(ensure_ascii=False, allow_nan=False,
                                   separators=(",", ":"), sort_keys=True)
        remaining = limit - 1  # final newline
        for part in encoder.iterencode(report):
            data = part.encode("utf-8")
            remaining -= len(data)
            if remaining < 0:
                raise ValueError("output byte limit exceeded")
            stream.write(data)
        stream.write(b"\n")
        stream.flush()
        os.fsync(stream.fileno())
        stream.close()
        os.link(stream.name, destination)
