"""Pause and resume Windows Update through the UX settings key.

Windows Settings writes these values under
HKLM\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings (verified on Windows 11
26H2: SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\UX\\Settings
does not exist). Pausing is reversible by deleting the values; the real limit
(35 days) is Windows', not an arbitrary app rule. Writes need administrator
rights.
"""
from __future__ import annotations

import logging
import winreg
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)

UX_KEY = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
VALUE_NAMES = (
    "PauseFeatureUpdatesStartTime",
    "PauseFeatureUpdatesEndTime",
    "PauseQualityUpdatesStartTime",
    "PauseQualityUpdatesEndTime",
    "PauseUpdatesExpiryTime",
)
MAX_DAYS = 35


def _stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def pause_values(days: int = 7, now: Optional[datetime] = None) -> Dict[str, str]:
    """The five REG_SZ values Windows Settings writes for a pause."""
    days = max(1, min(int(days), MAX_DAYS))
    current = now or datetime.now(timezone.utc)
    start = _stamp(current)
    end = _stamp(current + timedelta(days=days))
    return {
        "PauseFeatureUpdatesStartTime": start,
        "PauseFeatureUpdatesEndTime": end,
        "PauseQualityUpdatesStartTime": start,
        "PauseQualityUpdatesEndTime": end,
        "PauseUpdatesExpiryTime": end,
    }


def _is_expired(expiry_str: str, now: Optional[datetime] = None) -> bool:
    if not expiry_str:
        return True
    try:
        parsed = datetime.fromisoformat(expiry_str.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        current = now or datetime.now(timezone.utc)
        return parsed <= current
    except ValueError:
        return False


def is_pause_active(expiry_str: Optional[str], now: Optional[datetime] = None) -> bool:
    """Return True if ``expiry_str`` is a valid future UTC timestamp."""
    if not expiry_str:
        return False
    return not _is_expired(expiry_str, now=now)


def read_pause(
    reg=winreg,
    *,
    active_only: bool = False,
    now: Optional[datetime] = None,
) -> Tuple[Optional[str], str]:
    """(expiry string, reason) for the UX pause; (None, '') when not paused.

    When ``active_only=True``, expired timestamps in the past are treated as
    not paused and returned as ``(None, '')``.
    """
    wow64 = getattr(reg, "KEY_WOW64_64KEY", 0)
    try:
        key = reg.OpenKey(reg.HKEY_LOCAL_MACHINE, UX_KEY, 0, reg.KEY_READ | wow64)
    except FileNotFoundError:
        return None, ""
    except OSError as exc:
        return None, f"Could not read the pause state: {exc}"
    try:
        value, _kind = reg.QueryValueEx(key, "PauseUpdatesExpiryTime")
        text = str(value or "")
        if not text:
            return None, ""
        if active_only and _is_expired(text, now=now):
            return None, ""
        return text, ""
    except FileNotFoundError:
        return None, ""
    except OSError as exc:
        return None, f"Could not read the pause state: {exc}"
    finally:
        reg.CloseKey(key)


def pause_updates(days: int = 7, now: Optional[datetime] = None, reg=winreg) -> Tuple[bool, str]:
    values = pause_values(days, now)
    wow64 = getattr(reg, "KEY_WOW64_64KEY", 0)
    try:
        key = reg.CreateKeyEx(reg.HKEY_LOCAL_MACHINE, UX_KEY, 0, reg.KEY_SET_VALUE | wow64)
    except OSError as exc:
        return False, f"Could not pause updates (run as administrator): {exc}"
    try:
        for name, value in values.items():
            reg.SetValueEx(key, name, 0, reg.REG_SZ, value)
    except OSError as exc:
        return False, f"Could not write the pause values: {exc}"
    finally:
        reg.CloseKey(key)
    return True, f"Windows Update paused until {values['PauseUpdatesExpiryTime']}."


def resume_updates(reg=winreg) -> Tuple[bool, str]:
    wow64 = getattr(reg, "KEY_WOW64_64KEY", 0)
    try:
        key = reg.OpenKey(reg.HKEY_LOCAL_MACHINE, UX_KEY, 0, reg.KEY_SET_VALUE | wow64)
    except FileNotFoundError:
        return True, "No Windows Update pause was configured."
    except OSError as exc:
        return False, f"Could not resume updates (run as administrator): {exc}"
    removed = 0
    errors = []
    try:
        for name in VALUE_NAMES:
            try:
                reg.DeleteValue(key, name)
                removed += 1
            except FileNotFoundError as exc:
                logger.debug("Value %s already missing during resume: %s", name, exc)
            except OSError as exc:
                errors.append(f"{name}: {exc}")
    finally:
        reg.CloseKey(key)
    if errors:
        return False, "Could not remove every pause value: " + "; ".join(errors)
    return True, (f"Removed {removed} pause value(s)." if removed
                  else "No Windows Update pause was configured.")
