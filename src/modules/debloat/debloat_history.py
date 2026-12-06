"""A local, append-only log of Debloat apply actions -- what ran, when,
how many of what succeeded. No HTML report (see the audit's P14 note on
scope); a "View History" dialog reads this directly.
"""
import json
import os
from datetime import datetime
from typing import List
from core.atomic_io import atomic_write_json


def _history_path() -> str:
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    folder = os.path.join(base, "WindowsTweaker")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, "debloat_history.json")


def record(kind: str, success: int, total: int) -> None:
    path = _history_path()
    entries = []
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                entries = json.load(f)
        except (OSError, json.JSONDecodeError):
            entries = []
    entries.append({"at": datetime.now().isoformat(timespec="seconds"),
                    "kind": kind, "success": success, "total": total})
    try:
        atomic_write_json(path, entries[-200:], indent=2)
    except OSError as exc:
        import logging
        logging.getLogger(__name__).warning("Could not write debloat history to %s: %s", path, exc)


def recent(limit: int = 20) -> List[dict]:
    path = _history_path()
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as f:
            entries = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    return list(reversed(entries))[:limit]
