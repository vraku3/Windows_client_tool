"""Write actions for the Defender, network and credential controls.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
from typing import Any, Dict, Optional

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger


# ═══════════════════════════════════════════════════════════════════════════════
# Toggle helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _get_mp_pref_value(pref_name: str) -> Optional[int]:
    try:
        return snapshots.mp_preference().get(pref_name)
    except Exception:
        logger.warning("_get_mp_pref_value: falling back after an error", exc_info=True)
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# Additional toggle functions (15)
# ═══════════════════════════════════════════════════════════════════════════════

def set_defender_behavior_monitoring(enabled: bool) -> Dict[str, Any]:
    before_raw = _sr._get_mp_pref_value("DisableBehaviorMonitoring")
    before_val = None if before_raw is None else (before_raw == 0)
    result = _sr._set_mp_pref("DisableBehaviorMonitoring", 0 if enabled else 1, "Behaviour monitoring")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result

def set_defender_script_scanning(enabled: bool) -> Dict[str, Any]:
    before_raw = _sr._get_mp_pref_value("DisableScriptScanning")
    before_val = None if before_raw is None else (before_raw == 0)
    result = _sr._set_mp_pref("DisableScriptScanning", 0 if enabled else 1, "Script scanning")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result

def set_defender_email_scanning(enabled: bool) -> Dict[str, Any]:
    before_raw = _sr._get_mp_pref_value("DisableEmailScanning")
    before_val = None if before_raw is None else (before_raw == 0)
    result = _sr._set_mp_pref("DisableEmailScanning", 0 if enabled else 1, "Email scanning")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result

def set_defender_archive_scanning(enabled: bool) -> Dict[str, Any]:
    before_raw = _sr._get_mp_pref_value("DisableArchiveScanning")
    before_val = None if before_raw is None else (before_raw == 0)
    result = _sr._set_mp_pref("DisableArchiveScanning", 0 if enabled else 1, "Archive scanning")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result

def set_defender_ioav(enabled: bool) -> Dict[str, Any]:
    before_raw = _sr._get_mp_pref_value("DisableIOAVProtection")
    before_val = None if before_raw is None else (before_raw == 0)
    result = _sr._set_mp_pref("DisableIOAVProtection", 0 if enabled else 1, "IOAV protection")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result

def set_defender_removable_drive_scanning(enabled: bool) -> Dict[str, Any]:
    before_raw = _sr._get_mp_pref_value("DisableRemovableDriveScanning")
    before_val = None if before_raw is None else (before_raw == 0)
    result = _sr._set_mp_pref("DisableRemovableDriveScanning", 0 if enabled else 1, "Removable drive scanning")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result

def set_defender_catchup_scans(enabled: bool) -> Dict[str, Any]:
    before_quick = _sr._get_mp_pref_value("DisableCatchupQuickScan")
    before_full = _sr._get_mp_pref_value("DisableCatchupFullScan")
    before_val = {"quick": None if before_quick is None else (before_quick == 0),
                  "full": None if before_full is None else (before_full == 0)}
    new_val = 0 if enabled else 1
    r1 = _sr._set_mp_pref("DisableCatchupQuickScan", new_val, "Catch-up quick scan")
    r2 = _sr._set_mp_pref("DisableCatchupFullScan", new_val, "Catch-up full scan")
    success = r1["success"] and r2["success"]
    return {"success": success, "message": f"Catch-up scans {'enabled' if enabled else 'disabled'}",
            "before_value": before_val, "after_value": enabled,
            "action": "enable" if enabled else "disable"}

def set_defender_cloud_block_level(level: int) -> Dict[str, Any]:
    if level not in (0, 2, 4, 6):
        return {"success": False, "message": f"Invalid level: {level}. Use 0, 2, 4, or 6.",
                "before_value": None, "after_value": None, "action": "set_cloud_block_level"}
    before_val = _sr._get_mp_pref_value("CloudBlockLevel")
    result = _sr._set_mp_pref("CloudBlockLevel", level, f"Cloud block level ({level})")
    result["before_value"] = before_val
    result["after_value"] = level
    result["action"] = "set_cloud_block_level"
    return result

def set_llmnr(enabled: bool) -> Dict[str, Any]:
    key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
    before_val = _sr._reg_read(key, "EnableMulticast")
    ok = _sr._reg_write(key, "EnableMulticast", 1 if enabled else 0)
    return {"success": ok, "message": f"LLMNR {'enabled' if enabled else 'disabled'}",
            "before_value": before_val, "after_value": 1 if enabled else 0,
            "action": "enable" if enabled else "disable"}

def set_wpad(enabled: bool) -> Dict[str, Any]:
    key = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
    before_val = _sr._reg_read(key, "AutoDetect")
    ok = _sr._reg_write(key, "AutoDetect", 1 if enabled else 0)
    return {"success": ok, "message": f"WPAD {'enabled' if enabled else 'disabled'}",
            "before_value": before_val, "after_value": 1 if enabled else 0,
            "action": "enable" if enabled else "disable"}

def set_wdigest_credential_caching(enabled: bool) -> Dict[str, Any]:
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
    before_val = _sr._reg_read(key, "UseLogonCredential")
    ok = _sr._reg_write(key, "UseLogonCredential", 1 if enabled else 0)
    return {"success": ok, "message": f"WDigest caching {'enabled' if enabled else 'disabled'}",
            "before_value": before_val, "after_value": 1 if enabled else 0,
            "action": "enable" if enabled else "disable"}

def set_ntlm_level(level: int) -> Dict[str, Any]:
    if not isinstance(level, int) or level < 0 or level > 5:
        return {"success": False, "message": f"Invalid NTLM level: {level}. Must be 0-5.",
                "before_value": None, "after_value": None, "action": "set_ntlm_level"}
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
    before_val = _sr._reg_read(key, "LmCompatibilityLevel")
    ok = _sr._reg_write(key, "LmCompatibilityLevel", level)
    return {"success": ok, "message": f"NTLM level set to {level}",
            "before_value": before_val, "after_value": level,
            "action": "set_ntlm_level"}

def set_cached_logons(count: int) -> Dict[str, Any]:
    if not isinstance(count, int) or count < 0 or count > 50:
        return {"success": False, "message": f"Invalid count: {count}. Must be 0-50.",
                "before_value": None, "after_value": None, "action": "set_cached_logons"}
    key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    before_val = _sr._reg_read(key, "CachedLogonsCount", "REG_SZ")
    ok = _sr._reg_write(key, "CachedLogonsCount", str(count), "REG_SZ")
    return {"success": ok, "message": f"Cached logons set to {count}",
            "before_value": before_val, "after_value": count, "action": "set_cached_logons"}

def set_pagefile_clear(enabled: bool) -> Dict[str, Any]:
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"
    before_val = _sr._reg_read(key, "ClearPageFileAtShutdown")
    ok = _sr._reg_write(key, "ClearPageFileAtShutdown", 1 if enabled else 0)
    return {"success": ok, "message": f"Pagefile clear {'enabled' if enabled else 'disabled'}",
            "before_value": before_val, "after_value": 1 if enabled else 0,
            "action": "enable" if enabled else "disable"}

def set_ps_script_block_logging(enabled: bool) -> Dict[str, Any]:
    key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    before_val = _sr._reg_read(key, "EnableScriptBlockLogging")
    ok = _sr._reg_write(key, "EnableScriptBlockLogging", 1 if enabled else 0)
    return {"success": ok, "message": f"PS script block logging {'enabled' if enabled else 'disabled'}",
            "before_value": before_val, "after_value": 1 if enabled else 0,
            "action": "enable" if enabled else "disable"}
