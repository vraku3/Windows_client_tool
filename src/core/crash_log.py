"""Keep a trace of the crashes Python cannot catch.

An access violation inside Qt, sip or a COM call kills the process without
an exception: `sys.excepthook` never runs and app.log ends mid-sentence, so
the only evidence was Windows' own Application log. `faulthandler` writes
every thread's Python stack to a file at that moment.

How a crash is told apart from a normal run:
- `enable()` opens `faulthandler.log` fresh at every start.
- A clean exit (`mark_clean_exit()`, called just before `os._exit`) deletes it.
- So a `faulthandler.log` that holds a trace at the next start is a run that
  never reached its clean exit. It is moved to `crashes/crash-<stamp>.log`
  (the newest `KEEP` are kept) and reported once.

An empty leftover file (the process was ended from outside, or by a power
loss) is not reported: there is nothing in it to show. On Windows
faulthandler also logs some first-chance exceptions that native code then
handles; a run that survived those still exits cleanly and its file is
deleted, so they never reach the person.
"""
from __future__ import annotations

import faulthandler
import logging
import os
import time
from typing import IO, Optional

logger = logging.getLogger(__name__)

LOG_NAME = "faulthandler.log"
CRASH_DIR = "crashes"
KEEP = 10
_FATAL_MARKERS = ("Fatal Python error", "Windows fatal exception", "Current thread", "Thread 0x")

_stream: Optional[IO[str]] = None
_path: Optional[str] = None


def _archive_previous(app_data_dir: str) -> Optional[str]:
    """Move a trace left by a run that never exited cleanly; return its new path."""
    path = os.path.join(app_data_dir, LOG_NAME)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except FileNotFoundError:
        return None
    except OSError as e:
        logger.warning("crash_log: could not read %s: %s", path, e)
        return None
    if not any(marker in text for marker in _FATAL_MARKERS):
        return None
    folder = os.path.join(app_data_dir, CRASH_DIR)
    os.makedirs(folder, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(os.path.getmtime(path)))
    target = os.path.join(folder, f"crash-{stamp}.log")
    n = 1
    while os.path.exists(target):
        n += 1
        target = os.path.join(folder, f"crash-{stamp}-{n}.log")
    os.replace(path, target)
    _prune(folder)
    return target


def _prune(folder: str) -> None:
    names = sorted(n for n in os.listdir(folder) if n.startswith("crash-") and n.endswith(".log"))
    for name in names[:-KEEP]:
        try:
            os.remove(os.path.join(folder, name))
        except OSError as e:
            logger.warning("crash_log: could not remove old %s: %s", name, e)


def enable(app_data_dir: str) -> Optional[str]:
    """Start recording native crashes. Returns the archived path of a crash
    the PREVIOUS run left behind, or None. Never raises."""
    global _stream, _path
    previous = None
    try:
        previous = _archive_previous(app_data_dir)
    except OSError as e:
        logger.warning("crash_log: could not archive the previous crash trace: %s", e)
    try:
        _path = os.path.join(app_data_dir, LOG_NAME)
        _stream = open(_path, "w", encoding="utf-8")
        _stream.write(f"WinClientTool pid {os.getpid()} started {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        _stream.flush()
        faulthandler.enable(file=_stream, all_threads=True)
    except (OSError, RuntimeError, ValueError) as e:
        logger.warning("crash_log: faulthandler could not be enabled: %s", e)
        _stream = None
    return previous


def mark_clean_exit() -> None:
    """The run is ending normally: stop recording and drop this run's file."""
    global _stream
    if _stream is None:
        return
    try:
        faulthandler.disable()
        _stream.close()
        if _path:
            os.remove(_path)
    except OSError as e:
        logger.warning("crash_log: could not remove %s at exit: %s", _path, e)
    _stream = None


def read_excerpt(path: str, limit: int = 12000) -> str:
    """The end of a crash file (where the faulting stack is), for a dialog."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        return f"(could not read {path}: {e})"
    return text if len(text) <= limit else "...\n" + text[-limit:]
