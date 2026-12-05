"""Defender exclusions and per-severity threat-action readers and toggles.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
from typing import Any, Dict, List, Optional

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger


# Defender exclusions
#: What Get-MpPreference puts in an exclusion list for a non-administrator.
#: It does not refuse and it does not return an empty list -- it returns one
#: string saying it will not tell you, which len() happily counted as one
#: exclusion. Three of those read as "3 exclusions".
_EXCLUSION_REDACTED = "must be an administrator"

#: (display label, Get-MpPreference field). IP-address exclusions were left out
#: before and are exactly the kind an attacker adds to keep a C2 reachable.
_EXCLUSION_FIELDS = (("Paths", "ExclusionPath"),
                     ("Processes", "ExclusionProcess"),
                     ("Extensions", "ExclusionExtension"),
                     ("IP addresses", "ExclusionIpAddress"))

#: List this many entries per category in the detail panel; a real machine can
#: carry hundreds.
_EXCLUSION_LIST_CAP = 8


def _exclusion_items(raw) -> Optional[List[str]]:
    """The listed exclusions, or None if Defender redacted the list.

    Unelevated, Get-MpPreference does not refuse -- it answers with one string
    saying it will not tell you, which `len()` counted as one exclusion.
    """
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    items = [str(item).strip() for item in raw if str(item).strip()]
    if any(_EXCLUSION_REDACTED in item.lower() for item in items):
        return None
    return items


def _exclusion_count(raw) -> Optional[int]:
    """How many exclusions, or None if Defender redacted the list."""
    items = _sr._exclusion_items(raw)
    return None if items is None else len(items)


def _exclusion_entries_text(items: List[str]) -> str:
    text = "; ".join(items[:_EXCLUSION_LIST_CAP])
    extra = len(items) - _EXCLUSION_LIST_CAP
    return f"{text} … (+{extra} more)" if extra > 0 else text


def check_defender_exclusions() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Exclusions", f"Could not read: {reason}")]}
        listed = {label: _sr._exclusion_items(prefs.get(field))
                  for label, field in _EXCLUSION_FIELDS}
        if any(items is None for items in listed.values()):
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Exclusions",
                                 "Defender will not list exclusions to a "
                                 "non-administrator -- run elevated to see "
                                 "them")]}
        total = sum(len(items) for items in listed.values())
        color = "green" if total == 0 else ("amber" if total <= 5 else "red")
        details = [(label, str(len(listed[label])))
                   for label, _field in _EXCLUSION_FIELDS]
        for label, _field in _EXCLUSION_FIELDS:
            if listed[label]:
                details.append((f"{label} excluded",
                                _sr._exclusion_entries_text(listed[label])))
        return {"status": f"{total} exclusions", "color": color,
                "available": True, "total": total, "details": details}
    except Exception:
        logger.warning("check_defender_exclusions failed", exc_info=True)
        return {"status": "Error", "color": "amber", "details": []}

# Threat actions
#: ThreatAction, read off the live cmdlet on 2026-08-28:
#:   Clean=1 Quarantine=2 Remove=3 Allow=6 UserDefined=8 NoAction=9
#:   Block=10 None=11
#: 0 is NOT a member -- it is what Get-MpPreference reports for a severity
#: nobody has configured, which is why 11 ("None", the enum's own way of
#: saying unspecified) is what a revert can set and 0 is not.
_THREAT_ACTION_LABELS = {0: "Default (Defender decides)", 1: "Clean",
                         2: "Quarantine", 3: "Remove", 6: "Allow",
                         8: "UserDefined", 9: "NoAction", 10: "Block",
                         11: "None (not configured)"}

#: Action codes that leave a detection in place, or leave the decision unmade.
_THREAT_ACTION_UNPROTECTED = (0, 6, 9, 11)


def _threat_label(v):
    return _THREAT_ACTION_LABELS.get(v, f"Unknown ({v})")

def _threat_check(level_name: str, pref: str):
    """Defender's default action for one threat severity.

    A refused Get-MpPreference used to leave `v` as None, which is not in
    (0, 6, 9), so the card rendered GREEN while `enabled` said False: green
    to the eye and "unsafe" to the catalog, from a read that never happened.
    The refusal is now reported as a refusal, and `value` carries the raw
    action code the catalog compares against.
    """
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [(f"{level_name} Threat Action",
                                 f"Could not read: {reason}")]}
        v = prefs.get(pref)
        if v is None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [(f"{level_name} Threat Action",
                                 "Defender did not return this preference")]}
        lbl = _sr._threat_label(v)
        protected = v not in _THREAT_ACTION_UNPROTECTED
        return {"status": lbl, "color": "green" if protected else "red",
                "available": True, "value": v,
                "details": [(f"{level_name} Threat Action", lbl)],
                "enabled": protected}
    except Exception as exc:
        logger.warning("%s: check failed", "_threat_check", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}


# `def`, not `check_x = lambda: ...`: a lambda's __name__ is '<lambda>', which
# is useless in a traceback or a log line (Task 5, Ruling 18).
def check_defender_threat_low() -> Dict[str, Any]:
    return _sr._threat_check("Low", "LowThreatDefaultAction")


def check_defender_threat_moderate() -> Dict[str, Any]:
    return _sr._threat_check("Moderate", "ModerateThreatDefaultAction")


def check_defender_threat_high() -> Dict[str, Any]:
    return _sr._threat_check("High", "HighThreatDefaultAction")


def check_defender_threat_severe() -> Dict[str, Any]:
    return _sr._threat_check("Severe", "SevereThreatDefaultAction")

# Toggle: set threat actions
def _toggle_threat(pref: str, level: int, label: str) -> Dict[str, Any]:
    before = _sr._get_mp_pref_value(pref)
    result = _sr._set_mp_pref(pref, level, label)
    result["before_value"] = before
    result["after_value"] = level
    result["action"] = f"set_{label.lower().replace(' ','_')}"
    return result

def set_defender_threat_low(level: int):
    return _sr._toggle_threat("LowThreatDefaultAction", level, "Low threat action")


def set_defender_threat_moderate(level: int):
    return _sr._toggle_threat("ModerateThreatDefaultAction", level, "Moderate threat action")


def set_defender_threat_high(level: int):
    return _sr._toggle_threat("HighThreatDefaultAction", level, "High threat action")


def set_defender_threat_severe(level: int):
    return _sr._toggle_threat("SevereThreatDefaultAction", level, "Severe threat action")

# More Defender toggles
def set_defender_scan_only_idle(enabled: bool) -> Dict[str, Any]:
    before = _sr._get_mp_pref_value("ScanOnlyIfIdle")
    result = _sr._set_mp_pref("ScanOnlyIfIdle", 1 if enabled else 0, "Scan only if idle")
    result["before_value"] = before
    result["after_value"] = 1 if enabled else 0
    result["action"] = "enable" if enabled else "disable"
    return result

def set_defender_restore_point(enabled: bool) -> Dict[str, Any]:
    before = _sr._get_mp_pref_value("DisableRestorePoint")
    result = _sr._set_mp_pref("DisableRestorePoint", 0 if enabled else 1, "Restore point before scan")
    result["before_value"] = before
    result["after_value"] = 0 if enabled else 1
    result["action"] = "enable" if enabled else "disable"
    return result

def set_defender_intrusion_prevention(enabled: bool) -> Dict[str, Any]:
    before = _sr._get_mp_pref_value("DisableIntrusionPreventionSystem")
    result = _sr._set_mp_pref("DisableIntrusionPreventionSystem", 0 if enabled else 1, "Intrusion prevention")
    result["before_value"] = before
    result["after_value"] = 0 if enabled else 1
    result["action"] = "enable" if enabled else "disable"
    return result
