"""Write a file so that a reader only ever sees the old copy or the new one.

`open(path, "w")` truncates the file before writing it. A crash, a closed
app or an antivirus holding the file mid-write then leaves it empty or cut
short, and the next start reads a corrupt history, profile or manifest. These
helpers write a temp file beside the target (same volume), fsync it, and
`os.replace` it over the target -- atomic on NTFS. The rename is retried
briefly, because a scanner that opened the just-written file refuses it for a
moment (the same reason `ConfigManager._replace_with_retry` retries). On any
failure the temp file is removed and the error raised; the old file is intact.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import time
from typing import Any

_RETRIES = 5
logger = logging.getLogger(__name__)


def atomic_write_text(path: str | os.PathLike, text: str, encoding: str = "utf-8") -> None:
    """Replace `path` with `text` atomically. Creates the parent folder."""
    path = os.fspath(path)
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    # A temp name of its own per write: two writers never share one.
    descriptor, temporary = tempfile.mkstemp(
        prefix=os.path.basename(path) + ".", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(descriptor, "w", encoding=encoding, newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        for attempt in range(_RETRIES):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt == _RETRIES - 1:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        if os.path.exists(temporary):
            try:
                os.unlink(temporary)
            except OSError as e:
                # The error that brought us here (if any) is the one raised;
                # a stray .tmp harms no reader.
                logger.warning("could not remove temp file %s: %s", temporary, e)


def atomic_write_json(path: str | os.PathLike, data: Any, **dump_kwargs: Any) -> None:
    """`json.dump(data, open(path, "w"), **dump_kwargs)`, atomically.

    The JSON is rendered BEFORE anything touches the disk, so data that cannot
    be serialised raises with the old file untouched."""
    atomic_write_text(path, json.dumps(data, **dump_kwargs))
