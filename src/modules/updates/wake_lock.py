"""Win32 thread-scoped system wake lock for long-running maintenance tasks.

Calls ``kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)``
so Windows does not enter Modern Standby / S3 sleep mid-update, while still
allowing the display to turn off (no ``ES_DISPLAY_REQUIRED``).

IMPORTANT: ``SetThreadExecutionState`` is per-thread in Win32. Always enter
and exit this context manager on the worker thread that performs the work.
"""
from __future__ import annotations

import ctypes
import logging
import sys
from contextlib import contextmanager
from typing import Iterator

logger = logging.getLogger(__name__)

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


def _set_execution_state(flags: int) -> int:
    if sys.platform != "win32":
        return 0
    kernel32 = getattr(ctypes, "windll", None)
    if kernel32 is None:
        return 0
    return int(kernel32.kernel32.SetThreadExecutionState(flags))


@contextmanager
def execution_state_awake() -> Iterator[bool]:
    """Keep the system awake on the current thread for the duration of the block.

    Yields True if the wake lock was acquired, False if unavailable or failed.
    Always resets to ``ES_CONTINUOUS`` in ``finally``.
    """
    acquired = False
    try:
        prev = _set_execution_state(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)
        acquired = prev != 0
    except Exception:
        logger.warning("Failed to acquire system wake lock", exc_info=True)
    try:
        yield acquired
    finally:
        if acquired:
            try:
                _set_execution_state(ES_CONTINUOUS)
            except Exception:
                logger.warning("Failed to release system wake lock", exc_info=True)
