"""Run-history log for Update Center-style maintenance runs.

Stores a capped JSON array at {app_data_dir}/updates/history.json — mirrors
Update Center's Add-UcHistory (ts, freed, updates, wg fields), so the
maintenance report and any "last run" summary can read a consistent shape.
"""
import json
import logging
import os
import tempfile
import threading
from datetime import datetime
from typing import List, Optional

logger = logging.getLogger(__name__)
_history_lock = threading.RLock()

MAX_ENTRIES = 200


def _history_path(app_data_dir: str) -> str:
    updates_dir = os.path.join(app_data_dir, "updates")
    os.makedirs(updates_dir, exist_ok=True)
    return os.path.join(updates_dir, "history.json")


def load_history(app_data_dir: str) -> List[dict]:
    path = _history_path(app_data_dir)
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        logger.warning("Could not read history.json", exc_info=True)
        return []


def append_run(
    app_data_dir: str,
    freed_bytes: int = 0,
    updates_installed: Optional[int] = None,
    winget_count: Optional[int] = None,
    pending_restart: Optional[int] = None,
    apps_need_you: Optional[int] = None,
    machine_restart_pending: Optional[bool] = None,
) -> None:
    """Append one run entry, capped at the most recent MAX_ENTRIES."""
    with _history_lock:
        history = load_history(app_data_dir)
        history.append({
            "ts": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "freed": int(freed_bytes),
            "updates": int(updates_installed) if updates_installed is not None else None,
            "wg": int(winget_count) if winget_count is not None else None,
            "apps_confirmed": int(winget_count) if winget_count is not None else None,
            "pending_restart": int(pending_restart) if pending_restart is not None else None,
            "apps_need_you": int(apps_need_you) if apps_need_you is not None else None,
            "machine_restart_pending": machine_restart_pending,
        })
        if len(history) > MAX_ENTRIES:
            history = history[-MAX_ENTRIES:]
        path = _history_path(app_data_dir)
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".history_", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(history, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, path)
            tmp_path = None
        except Exception:
            logger.warning("Could not write history.json", exc_info=True)
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    logger.debug("append_run: OSError ignored", exc_info=True)
