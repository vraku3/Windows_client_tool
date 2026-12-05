"""System Health's own run-history log. Mirrors
modules/updates/history_writer.py's shape (a capped JSON array at
{app_data_dir}/<subfolder>/history.json) -- a separate file rather than
extending Update Center's own history, since this module's entries
({ts, action, command, returncode, findings_count}) don't fit Update
Center's ({ts, freed, updates, wg}) shape, and mixing unrelated history
streams into one file is worse than two small, separately-typed ones.
"""
import json
import logging
import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Set

logger = logging.getLogger(__name__)

MAX_ENTRIES = 200
FINDINGS_HISTORY_MAX = 50
_INFO_DEDUCTION_CAP = 10


def _history_path(app_data_dir: str) -> str:
    health_dir = os.path.join(app_data_dir, "system_health")
    os.makedirs(health_dir, exist_ok=True)
    return os.path.join(health_dir, "history.json")


def load_history(app_data_dir: str) -> List[dict]:
    path = _history_path(app_data_dir)
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        logger.warning("Could not read system_health history.json", exc_info=True)
        return []


def append_run(app_data_dir: str, *, action: str, command: str,
               returncode: int, findings_count: int = 0) -> None:
    history = load_history(app_data_dir)
    history.append({
        "ts": datetime.now().isoformat(timespec="seconds"),
        "action": action,
        "command": command,
        "returncode": returncode,
        "findings_count": findings_count,
    })
    history = history[-MAX_ENTRIES:]
    path = _history_path(app_data_dir)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)
    except Exception:
        logger.warning("Could not write system_health history.json", exc_info=True)


def compute_health_score(findings_list: Sequence[Any]) -> int:
    """Compute a 0..100 health score from a list of Finding objects (or dicts).

    Starts at 100:
    - -15 per error / danger / critical finding
    - -5 per warning finding
    - -1 per info / unknown finding (capped at -10 total)
    Clamped to [0, 100].
    """
    score = 100
    info_deduction = 0
    for item in findings_list:
        if isinstance(item, dict):
            sev = str(item.get("severity") or "").lower()
            fid = str(item.get("id") or "")
        else:
            sev = str(getattr(item, "severity", "") or "").lower()
            fid = str(getattr(item, "id", "") or "")

        if sev in ("error", "danger", "critical"):
            score -= 15
        elif sev == "warning":
            score -= 5
        elif sev == "info" or fid.endswith(":unknown"):
            if info_deduction < _INFO_DEDUCTION_CAP:
                info_deduction += 1
                score -= 1
    return max(0, min(100, score))


def _default_findings_history_path() -> str:
    app_data = os.environ.get("APPDATA") or os.path.expanduser("~")
    health_dir = os.path.join(app_data, "WindowsTweaker", "system_health")
    return os.path.join(health_dir, "findings_history.json")


def _load_findings_history(path: Optional[str] = None) -> List[Dict[str, Any]]:
    target = str(path) if path is not None else _default_findings_history_path()
    if not os.path.exists(target):
        return []
    try:
        with open(target, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        logger.warning("Could not read findings_history.json at %s", target, exc_info=True)
        return []


def _extract_finding_ids(findings_list: Sequence[Any]) -> List[str]:
    ids: List[str] = []
    for item in findings_list:
        fid = item.get("id", "") if isinstance(item, dict) else getattr(item, "id", "")
        if fid:
            ids.append(str(fid))
    return sorted(set(ids))


def save_findings_snapshot(findings_list: Sequence[Any], path: Optional[str] = None) -> Dict[str, Any]:
    """Persist a findings snapshot (timestamp, score, finding IDs) to findings_history.json (max 50 entries)."""
    target = str(path) if path is not None else _default_findings_history_path()
    history = _load_findings_history(target)
    snapshot: Dict[str, Any] = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "score": compute_health_score(findings_list),
        "ids": _extract_finding_ids(findings_list),
        "count": len(findings_list),
    }
    history.append(snapshot)
    history = history[-FINDINGS_HISTORY_MAX:]
    try:
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)
    except Exception:
        logger.warning("Could not write findings_history.json at %s", target, exc_info=True)
    return snapshot


def diff_with_previous(findings_list: Sequence[Any], path: Optional[str] = None) -> Dict[str, Any]:
    """Compare current findings against the most recent saved snapshot."""
    current_score = compute_health_score(findings_list)
    current_ids = set(_extract_finding_ids(findings_list))
    history = _load_findings_history(path)
    if not history:
        return {
            "new_ids": set(),
            "resolved_ids": set(),
            "previous_score": None,
            "current_score": current_score,
        }
    prev = history[-1]
    prev_ids = set(prev.get("ids") or [])
    prev_score = prev.get("score")
    return {
        "new_ids": current_ids - prev_ids,
        "resolved_ids": prev_ids - current_ids,
        "previous_score": prev_score,
        "current_score": current_score,
    }


def get_score_trend(path: Optional[str] = None, limit: int = 5) -> List[int]:
    """Return the last `limit` persisted health scores in chronological order."""
    if limit <= 0:
        return []
    history = _load_findings_history(path)
    scores: List[int] = []
    for entry in history:
        if not isinstance(entry, dict):
            continue
        val = entry.get("score")
        if isinstance(val, bool) or val is None:
            continue
        try:
            scores.append(int(val))
        except (TypeError, ValueError):
            logger.debug("get_score_trend: (TypeError, ValueError) ignored", exc_info=True)
            continue
    return scores[-limit:]


def _dismissed_path(app_data_dir: str) -> str:
    return os.path.join(app_data_dir, "system_health", "dismissed_findings.json")


def _save_dismissed(app_data_dir: str, dismissed: Set[str]) -> None:
    path = _dismissed_path(app_data_dir)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(sorted(dismissed), f, indent=2)
    except Exception:
        logger.warning("Could not write system_health dismissed_findings.json", exc_info=True)


def load_dismissed(app_data_dir: Optional[str]) -> Set[str]:
    """Load dismissed finding IDs from {app_data_dir}/system_health/dismissed_findings.json."""
    if not app_data_dir:
        return set()
    path = _dismissed_path(app_data_dir)
    if not os.path.exists(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            return set()
        return {item for item in data if isinstance(item, str) and item.strip()}
    except Exception:
        logger.warning("Could not read system_health dismissed_findings.json", exc_info=True)
        return set()


def dismiss_finding(app_data_dir: Optional[str], finding_id: str) -> Set[str]:
    """Persistently mark a finding ID as dismissed and return the updated set."""
    dismissed = load_dismissed(app_data_dir)
    fid = str(finding_id or "").strip()
    if fid:
        dismissed.add(fid)
        if app_data_dir:
            _save_dismissed(app_data_dir, dismissed)
    return dismissed


def restore_finding(app_data_dir: Optional[str], finding_id: str) -> Set[str]:
    """Remove a finding ID from the dismissed store and return the updated set."""
    dismissed = load_dismissed(app_data_dir)
    fid = str(finding_id or "").strip()
    if fid and fid in dismissed:
        dismissed.discard(fid)
        if app_data_dir:
            _save_dismissed(app_data_dir, dismissed)
    return dismissed


def clear_dismissed(app_data_dir: Optional[str]) -> None:
    """Clear all dismissed finding IDs."""
    if not app_data_dir:
        return
    _save_dismissed(app_data_dir, set())
