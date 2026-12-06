"""How long the app takes to open, by phase -- measured on every start.

Qt-free. ``main`` marks the phases (imports, App(), module imports, on_start,
window, first event-loop turn); the module registry times each module's
import and ``on_start``. At the first event-loop turn ``finish()`` logs one
summary line plus the slowest modules, and appends the run to
``%APPDATA%\\WindowsTweaker\\startup_times.json`` (newest ``KEEP`` runs) so
a change can be compared with the runs before it.

"Since process start" uses the process creation time from psutil; in the
portable onefile build that is the bootloader's PARENT process, which spends
time unpacking the archive before Python even starts, so that gap is reported
as its own phase ("unpack").
"""
from __future__ import annotations

import logging
import os
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("startup")

KEEP = 20
FILE_NAME = "startup_times.json"

_t0 = time.time()                     # when this module was first imported
_phases: List[Tuple[str, float]] = []  # (name, seconds), in order
_items: Dict[str, Dict[str, float]] = {"import": {}, "on_start": {}}
_last = _t0
_finished = False


def reset() -> None:
    """For tests."""
    global _t0, _last, _finished
    _t0 = _last = time.time()
    _phases.clear()
    for d in _items.values():
        d.clear()
    _finished = False


def process_started_at() -> Optional[float]:
    """Epoch seconds the process (or, onefile, its bootloader parent) began."""
    try:
        import psutil
        proc = psutil.Process()
        started = proc.create_time()
        if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
            parent = proc.parent()
            if parent is not None and os.path.basename(
                    parent.exe() or "").lower() == os.path.basename(sys.executable).lower():
                started = parent.create_time()
        return started
    except Exception:
        logger.debug("process start time not readable", exc_info=True)
        return None


def mark(name: str) -> None:
    """Close the phase running since the previous mark under ``name``."""
    global _last
    now = time.time()
    _phases.append((name, now - _last))
    _last = now


@contextmanager
def timed(kind: str, name: str):
    """Time one module's import or on_start (kind: "import" / "on_start")."""
    start = time.perf_counter()
    try:
        yield
    finally:
        _items.setdefault(kind, {})[name] = time.perf_counter() - start


def slowest(kind: str, n: int = 5) -> List[Tuple[str, float]]:
    return sorted(_items.get(kind, {}).items(), key=lambda kv: -kv[1])[:n]


def summary(process_start: Optional[float] = None) -> Dict:
    """Everything measured so far, as plain data (also what is saved)."""
    phases = list(_phases)
    if process_start is not None and process_start < _t0:
        phases.insert(0, ("before Python code", _t0 - process_start))
    total = sum(s for _n, s in phases)
    return {
        "at": datetime.now().isoformat(timespec="seconds"),
        "frozen": bool(getattr(sys, "frozen", False)),
        "total_s": round(total, 3),
        "phases": [[n, round(s, 3)] for n, s in phases],
        "slowest_import": [[n, round(s, 3)] for n, s in slowest("import")],
        "slowest_on_start": [[n, round(s, 3)] for n, s in slowest("on_start")],
    }


def format_line(data: Dict) -> str:
    phases = ", ".join(f"{n} {s:.2f}s" for n, s in data["phases"])
    line = f"Startup {data['total_s']:.2f}s ({phases})"
    for key, label in (("slowest_import", "slowest imports"),
                       ("slowest_on_start", "slowest on_start")):
        if data.get(key):
            line += f"; {label}: " + ", ".join(f"{n} {s:.2f}s" for n, s in data[key][:3])
    return line


def finish(app_data_dir: str) -> Optional[Dict]:
    """Log and save this run once; later calls do nothing."""
    global _finished
    if _finished:
        return None
    _finished = True
    data = summary(process_started_at())
    logger.info(format_line(data))
    if app_data_dir:
        try:
            _append(os.path.join(app_data_dir, FILE_NAME), data)
        except Exception:
            logger.warning("startup times not saved", exc_info=True)
    return data


def _append(path: str, data: Dict) -> None:
    import json
    from core.atomic_io import atomic_write_json
    runs: list = []
    try:
        with open(path, encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, list):
            runs = loaded
    except FileNotFoundError:
        logger.debug("%s not there yet; this is the first run recorded", path)
    except (OSError, ValueError):
        logger.warning("%s unreadable; starting it again", path, exc_info=True)
    runs.append(data)
    atomic_write_json(path, runs[-KEEP:], indent=1)
