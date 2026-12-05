"""Microsoft Defender preference, scan and engine readers.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
from typing import Any, Dict

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger


# ═══════════════════════════════════════════════════════════════════════════════
# CATEGORY A — DEFENDER DETAILS (15 checks)
# ═══════════════════════════════════════════════════════════════════════════════

def _mp_pref_flag_check(field: str, label: str, invert: bool = True,
                         good_color: str = "green", bad_color: str = "red") -> Dict[str, Any]:
    """Shared shape for a single-field Get-MpPreference on/off reader.

    `invert=True` matches the many `Disable*` fields, where 0 means enabled.
    """
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [(label, f"Could not read: {reason}")]}
        raw = prefs.get(field, 0)
        enabled = (not bool(raw)) if invert else bool(raw)
        return {"status": "On" if enabled else "Off",
                "color": good_color if enabled else bad_color,
                "available": True, "enabled": enabled,
                "details": [(label, "On" if enabled else "Off")]}
    except Exception as exc:
        logger.warning("%s: check failed", "_mp_pref_flag_check", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}


def check_defender_behavior_monitoring() -> Dict[str, Any]:
    return _sr._mp_pref_flag_check("DisableBehaviorMonitoring", "Behavior Monitoring")

def check_defender_nis() -> Dict[str, Any]:
    try:
        status = snapshots.mp_computer_status()
        reason = snapshots.unavailable("mp_computer_status")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("NIS", f"Could not read: {reason}")]}
        nis = bool(status.get("NISEnabled", False))
        return {"status": "On" if nis else "Off", "color": "green" if nis else "red",
                "available": True,
                "details": [("Network Inspection System", "On" if nis else "Off")], "enabled": nis}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_nis", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_script_scanning() -> Dict[str, Any]:
    return _sr._mp_pref_flag_check("DisableScriptScanning", "Script Scanning")

def check_defender_ioav() -> Dict[str, Any]:
    return _sr._mp_pref_flag_check("DisableIOAVProtection", "Downloaded Files Scanning")

def check_defender_email_scanning() -> Dict[str, Any]:
    return _sr._mp_pref_flag_check("DisableEmailScanning", "Email Scanning")

def check_defender_archive_scanning() -> Dict[str, Any]:
    return _sr._mp_pref_flag_check("DisableArchiveScanning", "Archive Scanning")

def check_defender_removable_drive() -> Dict[str, Any]:
    return _sr._mp_pref_flag_check("DisableRemovableDriveScanning", "Removable Drive Scanning")

def check_defender_cloud_timeout() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Cloud Timeout", f"Could not read: {reason}")]}
        # Get-MpPreference returns CloudExtendedTimeout, never "CloudTimeout".
        # Asking for the name that does not exist meant the `.get()` default
        # was the answer on every machine: a flat "50s / green" that had read
        # nothing. It is 0 on this one.
        timeout = prefs.get("CloudExtendedTimeout", 0)
        color, label = (("green", f"+{timeout}s") if timeout >= 30
                        else ("amber", f"+{timeout}s (short)"))
        return {"status": label, "color": color, "available": True,
                "seconds": timeout,
                "details": [("Cloud Extended Timeout",
                             f"+{timeout}s on top of the 10s default")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_cloud_timeout", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_cloud_block_level() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Cloud Block Level", f"Could not read: {reason}")]}
        level = prefs.get("CloudBlockLevel", 0)
        # Microsoft's own value names for Set-MpPreference -CloudBlockLevel.
        # This table used to read 2 as "Low" and 6 as "High", naming every
        # level above Default one step too low.
        labels = {0: "Default", 1: "Moderate", 2: "High", 4: "High+",
                  6: "Zero Tolerance"}
        label = labels.get(level, f"Unknown ({level})")
        # High (2) is the level the catalog asks for, so it cannot render amber.
        color = "green" if level >= 2 else "amber"
        return {"status": label, "color": color, "available": True,
                "level": level,
                "details": [("Cloud Block Level", f"Level {level} - {label}")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_cloud_block_level", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_cpu_usage() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("CPU Load Limit", f"Could not read: {reason}")]}
        cpu = prefs.get("ScanAvgCPULoadFactor", 50)
        color = "green" if cpu <= 50 else "amber"
        return {"status": f"{cpu}%", "color": color, "available": True,
                "percent": cpu,
                "details": [("Scan CPU Load Limit", f"{cpu}%")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_cpu_usage", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_check_signatures() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Check Signatures Before Scan", f"Could not read: {reason}")]}
        enabled = bool(prefs.get("CheckForSignaturesBeforeRunningScan", False))
        return {"status": "On" if enabled else "Off", "color": "green" if enabled else "amber",
                "available": True,
                "details": [("Check Signatures Before Scan", "Yes" if enabled else "No")], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_check_signatures", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_catchup_scan() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Catchup Scans", f"Could not read: {reason}")]}
        quick = bool(prefs.get("DisableCatchupQuickScan", False))
        full = bool(prefs.get("DisableCatchupFullScan", False))
        both_disabled = quick and full
        return {"status": "Enabled" if not both_disabled else "Both Disabled",
                "color": "green" if not both_disabled else "red",
                "available": True,
                "details": [("Catchup Quick Scan", "Enabled" if not quick else "Disabled"),
                            ("Catchup Full Scan", "Enabled" if not full else "Disabled")],
                "enabled": not both_disabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_catchup_scan", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_threats() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._ps("(Get-MpThreatDetection -ErrorAction SilentlyContinue | Measure-Object).Count", timeout=30)
        if rc != 0 or out is None:
            return {"status": "Unknown", "color": "amber", "details": [("Threats Detected", "WMI failed")]}
        count = int(out.strip()) if out.strip().isdigit() else 0
        return {"status": "No active threats" if count == 0 else f"{count} threat(s)",
                "color": "green" if count == 0 else "red",
                "details": [("Active Threats", str(count))]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_threats", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_quarantine() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._ps("(Get-MpThreat -ErrorAction SilentlyContinue | Measure-Object).Count", timeout=30)
        if rc != 0 or out is None:
            return {"status": "Unknown", "color": "amber", "details": [("Quarantined Items", "WMI failed")]}
        count = int(out.strip()) if out.strip().isdigit() else 0
        return {"status": "Empty" if count == 0 else f"{count} item(s)",
                "color": "green" if count == 0 else "amber",
                "details": [("Quarantined Items", str(count))]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_quarantine", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_last_scan() -> Dict[str, Any]:
    try:
        data = snapshots.mp_computer_status()
        reason = snapshots.unavailable("mp_computer_status")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Last Scans", f"Could not read: {reason}")]}
        def fmt(raw):
            if not raw or str(raw).startswith("0001"):
                return "Never"
            try:
                from datetime import datetime
                dt = datetime.strptime(str(raw)[:19], "%Y-%m-%dT%H:%M:%S")
                return dt.strftime("%Y-%m-%d %H:%M")
            except Exception:
                logger.debug("fmt: falling back after an error", exc_info=True)
                return str(raw)[:16]
        quick_raw = data.get("QuickScanStartTime", "")
        full_raw = data.get("FullScanStartTime", "")
        quick = fmt(quick_raw)
        full = fmt(full_raw)
        if full != "Never":
            return {"status": "Scanned", "color": "green", "available": True,
                    "details": [("Last Quick Scan", quick), ("Last Full Scan", full)]}
        elif quick != "Never":
            return {"status": "Quick scan only", "color": "amber", "available": True,
                    "details": [("Last Quick Scan", quick), ("Last Full Scan", "Never")]}
        return {"status": "Never scanned", "color": "red", "available": True,
                "details": [("Last Quick Scan", "Never"), ("Last Full Scan", "Never")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_last_scan", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_engine_version() -> Dict[str, Any]:
    try:
        status = snapshots.mp_computer_status()
        reason = snapshots.unavailable("mp_computer_status")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Engine Version", f"Could not read: {reason}")]}
        ver = str(status.get("AMEngineVersion", "Unknown"))
        return {"status": ver, "color": "green", "available": True,
                "details": [("AM Engine Version", ver)]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_engine_version", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_av_mode() -> Dict[str, Any]:
    try:
        status = snapshots.mp_computer_status()
        reason = snapshots.unavailable("mp_computer_status")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("AV Mode", f"Could not read: {reason}")]}
        mode = status.get("AMRunningMode", -1)
        if isinstance(mode, str):
            label = mode
        else:
            mode_map = {0: "Normal", 1: "Passive", 2: "EDR Block", 3: "SxS"}
            label = mode_map.get(mode, f"Unknown ({mode})")
        color = "green" if "Normal" in str(label) else ("amber" if "Passive" in str(label) else "red")
        return {"status": label, "color": color, "available": True,
                "details": [("Defender AV Mode", label)]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_av_mode", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_oobe() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("OOBE RTP", f"Could not read: {reason}")]}
        enabled = bool(prefs.get("OobeEnableRtpAndSigUpdate", False))
        return {"status": "On" if enabled else "Off", "color": "green" if enabled else "amber",
                "available": True,
                "details": [("OOBE RTP + Sig Update", "On" if enabled else "Off")], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_oobe", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_asr_rules() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("ASR Rules", f"Could not read: {reason}")]}
        ids = prefs.get("AttackSurfaceReductionRules_Ids", []) or []
        count = len(ids) if isinstance(ids, list) else (1 if ids else 0)
        if count == 0:
            return {"status": "No Rules", "color": "red", "available": True,
                    "details": [("ASR Rules", "None configured")], "enabled": False}
        return {"status": f"{count} Rules", "color": "green", "available": True,
                "details": [("ASR Rules Configured", str(count))], "enabled": True, "rule_count": count}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_asr_rules", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_elam() -> Dict[str, Any]:
    try:
        status = snapshots.mp_computer_status()
        reason = snapshots.unavailable("mp_computer_status")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("ELAM", f"Could not read: {reason}")]}
        enabled = bool(status.get("AMServiceEnabled", False))
        return {"status": "On" if enabled else "Off", "color": "green" if enabled else "red",
                "available": True,
                "details": [("ELAM (Early Launch Antimalware)", "On" if enabled else "Off")], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_elam", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_defender_scanning_history() -> Dict[str, Any]:
    try:
        status = snapshots.mp_computer_status()
        reason = snapshots.unavailable("mp_computer_status")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Scan History", f"Could not read: {reason}")]}
        quick = str(status.get("QuickScanEndTime", "Never"))
        sig = str(status.get("QuickScanSignatureVersion", "?"))
        return {"status": "History Available" if quick != "Never" else "No History",
                "color": "green" if quick != "Never" else "amber",
                "available": True,
                "details": [("Last Quick Scan", quick[:19]), ("Signature Version", sig)]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_defender_scanning_history", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}
