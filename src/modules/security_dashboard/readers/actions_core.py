"""Toggle/write actions for the core controls, and the Security event reader.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
from typing import Any, Dict, List

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger


# ── Toggle / Write Actions ─────────────────────────────────────────────────

def _set_mp_pref(pref_name: str, value: int, label: str) -> Dict[str, Any]:
    """Set a Defender preference and return result dict."""
    rc, out, err = _sr._ps(
        f"$ErrorActionPreference='Stop'; try {{ Set-MpPreference -{pref_name} {value}; "
        f"Write-Output 'SUCCESS' }} catch {{ Write-Error $_.Exception.Message }}",
        timeout=30
    )
    if rc == 0 and "SUCCESS" in out:
        return {"success": True, "message": f"{label} set successfully"}
    return {"success": False, "message": err or out or "Unknown error setting preference"}


def get_defender_realtime() -> Dict[str, Any]:
    """Get current real-time protection state for toggling."""
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"enabled": None, "error": reason}
        disabled = prefs.get("DisableRealtimeMonitoring", False)
        return {"enabled": not disabled, "raw": prefs}
    except Exception as e:
        return {"enabled": None, "error": str(e)}


def set_defender_realtime(enabled: bool) -> Dict[str, Any]:
    """Enable or disable Defender real-time protection."""
    before = _sr.get_defender_realtime()
    before_val = before.get("enabled")
    result = _sr._set_mp_pref("DisableRealtimeMonitoring", 0 if enabled else 1,
                          "Real-time protection")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result


def set_defender_cloud(enabled: bool, map_level: int = 2) -> Dict[str, Any]:
    """Enable or disable cloud-delivered protection (MAPS)."""
    before = _sr.check_cloud_protection()
    before_val = before.get("maps_level")
    result = _sr._set_mp_pref("MAPSReporting", map_level if enabled else 0,
                          "Cloud protection")
    # Also set sample submission to auto-safe when enabling cloud
    if enabled:
        _sr._set_mp_pref("SubmitSamplesConsent", 1, "Auto sample submission")
    result["before_value"] = before_val
    result["after_value"] = map_level if enabled else 0
    result["action"] = "enable" if enabled else "disable"
    return result


def set_defender_sample_submission(enabled: bool, level: int = 1) -> Dict[str, Any]:
    """Enable or disable automatic sample submission."""
    before_data = _sr.check_cloud_protection()
    before_val = before_data.get("samples_level")
    result = _sr._set_mp_pref("SubmitSamplesConsent", level if enabled else 0,
                          "Sample submission")
    result["before_value"] = before_val
    result["after_value"] = level if enabled else 0
    result["action"] = "enable" if enabled else "disable"
    return result


def set_pua_protection(enabled: bool, level: int = 1) -> Dict[str, Any]:
    """Enable or disable PUA protection."""
    before = _sr.check_pua_protection()
    before_val = before.get("level")
    result = _sr._set_mp_pref("PUAProtection", level if enabled else 0,
                          "PUA protection")
    result["before_value"] = before_val
    result["after_value"] = level if enabled else 0
    result["action"] = "enable" if enabled else "disable"
    return result


def set_controlled_folder_access(enabled: bool) -> Dict[str, Any]:
    """Enable or disable Controlled Folder Access."""
    before = _sr.check_controlled_folder_access()
    before_val = before.get("enabled")
    result = _sr._set_mp_pref("EnableControlledFolderAccess", 1 if enabled else 0,
                          "Controlled Folder Access")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result


def set_network_protection_defender(enabled: bool, level: int = 1) -> Dict[str, Any]:
    """Enable or disable network protection."""
    before = _sr.check_network_protection_defender()
    before_val = before.get("level")
    result = _sr._set_mp_pref("EnableNetworkProtection", level if enabled else 0,
                          "Network protection")
    result["before_value"] = before_val
    result["after_value"] = level if enabled else 0
    result["action"] = "enable" if enabled else "disable"
    return result


def set_tamper_protection(enabled: bool) -> Dict[str, Any]:
    """Enable or disable Tamper Protection."""
    before = _sr.check_tamper_protection()
    before_val = before.get("enabled")
    new_val = 0 if enabled else 1  # Inverted: DisableTamperProtection=0 means enabled
    result = _sr._set_mp_pref("DisableTamperProtection", new_val, "Tamper protection")
    result["before_value"] = before_val
    result["after_value"] = enabled
    result["action"] = "enable" if enabled else "disable"
    return result


def set_firewall_profile(profile: str, enabled: bool) -> Dict[str, Any]:
    """Enable or disable a firewall profile (Domain, Private, or Public)."""
    profile_map = {"Domain": "domainprofile", "Private": "privateprofile", "Public": "publicprofile"}
    netsh_profile = profile_map.get(profile, profile.lower() + "profile")
    state = "on" if enabled else "off"
    rc, out, err = _sr._cmd_run(
        ["netsh", "advfirewall", "set", netsh_profile, "state", state],
        timeout=30
    )
    if rc == 0:
        return {"success": True, "message": f"{profile} firewall turned {state}",
                "before_value": not enabled, "after_value": enabled,
                "action": "enable" if enabled else "disable"}
    return {"success": False, "message": err or out or f"Failed to set {profile} firewall"}


def set_smartscreen(enabled: bool) -> Dict[str, Any]:
    """Enable or disable SmartScreen via registry policy."""
    before = _sr.check_smartscreen()
    before_val = before.get("enabled")
    key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System"
    ok = _sr._reg_write(key, "EnableSmartScreen", 1 if enabled else 0, "REG_DWORD")
    if ok:
        return {"success": True, "message": f"SmartScreen {'enabled' if enabled else 'disabled'}",
                "before_value": before_val, "after_value": enabled,
                "action": "enable" if enabled else "disable"}
    return {"success": False, "message": "Failed to write registry key"}


def set_lsass_protection(enabled: bool) -> Dict[str, Any]:
    """Enable or disable LSASS Protected Process Light (requires reboot)."""
    before = _sr.check_lsass_protection()
    before_val = before.get("enabled")
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
    ok = _sr._reg_write(key, "RunAsPPL", 1 if enabled else 0, "REG_DWORD")
    if ok:
        msg = f"LSASS protection {'enabled' if enabled else 'disabled'} (reboot required)"
        return {"success": True, "message": msg,
                "before_value": before_val, "after_value": enabled,
                "action": "enable" if enabled else "disable",
                "reboot_required": True}
    return {"success": False, "message": "Failed to write LSASS registry key"}


def set_uac_level(enable_lua: bool = True, consent_level: int = 2) -> Dict[str, Any]:
    """Configure UAC level. consent_level: 0=never, 1=no dim, 2=dim, 3=default, 4=always, 5=max."""
    before = _sr.check_uac()
    key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    ok1 = _sr._reg_write(key, "EnableLUA", 1 if enable_lua else 0)
    ok2 = _sr._reg_write(key, "ConsentPromptBehaviorAdmin", consent_level)
    ok3 = _sr._reg_write(key, "PromptOnSecureDesktop", 1)
    success = ok1 and ok2 and ok3
    return {
        "success": success,
        "message": f"UAC {'enabled' if enable_lua else 'disabled'} at level {consent_level}"
        if success else "Failed to configure UAC",
        "before_value": before, "after_value": {"enable_lua": enable_lua, "level": consent_level},
        "action": "configure_uac",
    }


def run_quick_scan() -> Dict[str, Any]:
    """Run a Windows Defender quick scan."""
    mp = _sr._resolve_mpcmdrun()
    rc, out, err = _sr._cmd_run([mp, "-Scan", "-ScanType", "1"], timeout=600)
    return {
        "success": rc == 0,
        "stdout": out, "stderr": err,
        "message": "Quick scan completed" if rc == 0 else
        f"Scan returned code {rc}: " + (err or out)[:200]
    }


def run_update_definitions() -> Dict[str, Any]:
    """Update Windows Defender signature definitions."""
    mp = _sr._resolve_mpcmdrun()
    rc, out, err = _sr._cmd_run([mp, "-SignatureUpdate"], timeout=300)
    return {
        "success": rc == 0,
        "stdout": out, "stderr": err,
        "message": "Definitions updated" if rc == 0 else
        f"Update returned code {rc}: " + (err or out)[:200]
    }


class SecurityLogUnreadable(Exception):
    """The Security log could not be read (almost always: not elevated)."""


def get_security_events(count: int = 30) -> List[Dict[str, str]]:
    """Retrieve recent security events from the Security log.

    Raises SecurityLogUnreadable when the read is refused. It used to return
    [] for that, so an unelevated session was told "Nothing found in the
    Security log" about a log it was never allowed to open.
    """
    try:
        rc, out, err = _sr._cmd_run(
            ["wevtutil", "qe", "Security", f"/c:{count}", "/f:text", "/rd:true"],
            timeout=30
        )
        if rc != 0:
            reason = (err or out or "").strip().splitlines()
            raise SecurityLogUnreadable(
                reason[0] if reason else f"wevtutil exited {rc}")
        events = []
        current = {}
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("Event["):
                if current:
                    events.append(current)
                current = {}
            elif line.startswith("EventID:"):
                current["event_id"] = line.split(":", 1)[1].strip()
            elif line.startswith("TimeCreated:"):
                tc = line.split(":", 1)[1].strip()
                tc = tc.replace("SystemTime=", "")
                try:
                    from datetime import datetime
                    dt = datetime.fromisoformat(tc[:19])
                    current["time"] = dt.strftime("%Y-%m-%d %H:%M")
                except Exception:
                    logger.debug("get_security_events: falling back after an error", exc_info=True)
                    current["time"] = tc[:16]
            elif line.startswith("Message:"):
                current["message"] = line.split(":", 1)[1].strip()
                msg = current["message"]
                eid = current.get("event_id", "")
                if "4624" in eid:
                    current["description"] = "Logon success"
                elif "4625" in eid:
                    current["description"] = "Logon failure"
                elif "4634" in eid:
                    current["description"] = "Logoff"
                elif "4648" in eid:
                    current["description"] = "Explicit credential logon"
                elif "4657" in eid:
                    current["description"] = "Registry value modified"
                elif "4672" in eid:
                    current["description"] = "Special privileges assigned"
                elif "4688" in eid:
                    current["description"] = "Process created"
                elif "4720" in eid:
                    current["description"] = "User account created"
                elif "4722" in eid:
                    current["description"] = "User account enabled"
                elif "4723" in eid:
                    current["description"] = "Password change attempt"
                elif "4724" in eid:
                    current["description"] = "Password reset attempt"
                elif "4725" in eid:
                    current["description"] = "User account disabled"
                elif "4726" in eid:
                    current["description"] = "User account deleted"
                elif "4740" in eid:
                    current["description"] = "Account locked out"
                elif "1102" in eid:
                    current["description"] = "🛑 Audit log cleared"
                elif "5140" in eid:
                    current["description"] = "Network share accessed"
                elif "5156" in eid:
                    current["description"] = "WFP connection allowed"
                elif "5157" in eid:
                    current["description"] = "WFP connection blocked"
                else:
                    current["description"] = msg[:80] if len(msg) > 80 else msg
        if current:
            events.append(current)

        known_ids = {"4624", "4625", "4634", "4648", "4657", "4672", "4688",
                     "4720", "4722", "4723", "4724", "4725", "4726", "4740",
                     "1102", "5140", "5156", "5157"}
        return [e for e in events if e.get("event_id") in known_ids]
    except SecurityLogUnreadable:
        raise
    except Exception:
        logger.warning("could not parse the Security log output", exc_info=True)
        return []
