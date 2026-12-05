"""Service and optional-feature readers/toggles, power state, Core Isolation.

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
from ..security_reader import (  # noqa: F401
    RegistryReadError,
)


# ═══════════════════════════════════════════════════════════════════════════════
# CATEGORY E — SERVICES STATUS (20 checks)
# ═══════════════════════════════════════════════════════════════════════════════

def _check_service(service_name: str, display: str, good_running: bool = True) -> Dict[str, Any]:
    try:
        services = snapshots.service_states()
        reason = snapshots.unavailable("service_states")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [(display, f"Could not read: {reason}")]}
        info = services.get(service_name.lower())
        if info is None:
            return {"status": "Not Found", "color": "amber", "available": True,
                    "details": [(display, "Service not found")],
                    "enabled": False, "disabled": True}
        facts = _sr._service_facts(info)
        running = facts["running"]
        if running:
            color, status = ("green", "Running") if good_running else ("red", "Running")
        else:
            color, status = ("red", "Stopped") if good_running else ("green", "Stopped")
        return {"status": status, "color": color, "available": True,
                "enabled": running, "disabled": facts["disabled"],
                "start_type": facts["start_label"],
                "details": [(f"{display} Service",
                             f"{facts['status_label']} "
                             f"({facts['start_label']} start)")]}
    except Exception as exc:
        logger.warning("%s: check failed", "_check_service", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [(display, f"Check failed: {exc}")], "enabled": False}


def check_service_lanman_workstation() -> Dict[str, Any]:
    return _sr._check_service("LanmanWorkstation", "Lanman Workstation", good_running=True)

def check_service_lanman_server() -> Dict[str, Any]:
    return _sr._check_service("LanmanServer", "Lanman Server", good_running=False)

def check_service_xbox_game_save() -> Dict[str, Any]:
    return _sr._check_service("XblGameSave", "Xbox Game Save", good_running=False)

def check_service_xbox_accessory() -> Dict[str, Any]:
    return _sr._check_service("XboxGipSvc", "Xbox Accessory Management", good_running=False)

def check_service_diag_track() -> Dict[str, Any]:
    return _sr._check_service("DiagTrack", "Connected User Experiences / Telemetry", good_running=False)

def check_service_maps_broker() -> Dict[str, Any]:
    return _sr._check_service("MapsBroker", "Maps Broker", good_running=False)

def check_service_walletsvc() -> Dict[str, Any]:
    return _sr._check_service("WalletService", "Wallet Service", good_running=False)

def check_service_fdrespub() -> Dict[str, Any]:
    return _sr._check_service("FDResPub", "Function Discovery Publication", good_running=False)

def check_service_net_tcp_port_sharing() -> Dict[str, Any]:
    return _sr._check_service("NetTcpPortSharing", "Net.Tcp Port Sharing", good_running=False)

def check_service_remote_access_connection() -> Dict[str, Any]:
    return _sr._check_service("RasMan", "Remote Access Connection Manager", good_running=False)

def check_service_telephony() -> Dict[str, Any]:
    return _sr._check_service("TapiSrv", "Telephony", good_running=False)

# ═══════════════════════════════════════════════════════════════════════════════
# CATEGORY F — SERVICE TOGGLES (10)
# ═══════════════════════════════════════════════════════════════════════════════

def _set_service_startup(svc: str, label: str, enabled: bool) -> Dict[str, Any]:
    startup = "Automatic" if enabled else "Disabled"
    try:
        info = snapshots.service_states().get(svc.lower())
        before_val = info.get("start_type", "Unknown") if info else None
    except Exception:
        logger.warning("_set_service_startup: falling back after an error", exc_info=True)
        before_val = None

    rc, out, err = _sr._ps(
        f"$ErrorActionPreference='Stop'; try {{ Set-Service {svc} -StartupType {startup}; Write-Output 'SUCCESS' }} "
        f"catch {{ Write-Error $_.Exception.Message }}",
        timeout=30)
    success = rc == 0 and "SUCCESS" in out
    msg = f"{label} set to {startup}" if success else (err or out or f"Failed to set {label}")
    return {"success": success, "message": msg, "before_value": before_val,
            "after_value": startup, "action": "enable" if enabled else "disable"}


def set_service_wsearch(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("WSearch", "Windows Search", enabled)

def set_service_sysmain(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("SysMain", "SysMain / Superfetch", enabled)

def set_service_fax(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("Fax", "Fax", enabled)

def set_service_xbox_live(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("XboxNetApiSvc", "Xbox Live Networking", enabled)

def set_service_diag_track(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("DiagTrack", "Connected User Experiences", enabled)

def set_service_wpn(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("WpnService", "Push Notifications", enabled)

def set_service_maps_broker(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("MapsBroker", "Maps Broker", enabled)

def set_service_fdphost(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("fdPHost", "Function Discovery Provider", enabled)

def set_service_webclient(enabled: bool) -> Dict[str, Any]:
    return _sr._set_service_startup("WebClient", "WebClient", enabled)

def set_service_remote_registry_disabled() -> Dict[str, Any]:
    try:
        info = snapshots.service_states().get("remoteregistry")
        before_val = info.get("start_type", "Unknown") if info else None
    except Exception:
        logger.warning("set_service_remote_registry_disabled: falling back after an error", exc_info=True)
        before_val = None
    rc, out, err = _sr._cmd_run(["sc", "config", "RemoteRegistry", "start=", "disabled"], timeout=15)
    success = rc == 0
    msg = "RemoteRegistry set to disabled" if success else (err or out or "Failed to set RemoteRegistry")
    return {"success": success, "message": msg, "before_value": before_val,
            "after_value": "Disabled", "action": "disable"}


# ═══════════════════════════════════════════════════════════════════════════════
# CATEGORY G — WINDOWS FEATURES (10 checks)
# ═══════════════════════════════════════════════════════════════════════════════

def _check_win_feature(feature: str, label: str, good_enabled: bool = True) -> Dict[str, Any]:
    try:
        features = snapshots.optional_features()
        reason = snapshots.unavailable("optional_features")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [(label, f"Could not read: {reason}")]}
        state = features.get(feature.lower())
        if state is None:
            return {"status": "Not Available", "color": "amber", "available": True,
                    "details": [(label, "Feature not found")], "enabled": False}
        enabled = "Enabled" in state
        if enabled:
            color, status = ("green", "Enabled") if good_enabled else ("red", "Enabled")
        else:
            color, status = ("red", "Disabled") if good_enabled else ("green", "Disabled")
        return {"status": status, "color": color, "available": True,
                "details": [(label, state)], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "_check_win_feature", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [(label, f"Check failed: {exc}")], "enabled": False}


def check_feature_windows_media_player() -> Dict[str, Any]:
    return _sr._check_win_feature("MediaPlayback", "Windows Media Player", good_enabled=False)

def check_feature_work_folders() -> Dict[str, Any]:
    return _sr._check_win_feature("WorkFolders-Client", "Work Folders Client", good_enabled=False)

def check_feature_print_xps() -> Dict[str, Any]:
    return _sr._check_win_feature("Printing-XPSServices-Features", "XPS Document Services", good_enabled=False)

def check_feature_internet_explorer() -> Dict[str, Any]:
    return _sr._check_win_feature("Internet-Explorer-Optional-amd64", "Internet Explorer 11", good_enabled=False)

def check_feature_netfx3() -> Dict[str, Any]:
    return _sr._check_win_feature("NetFx3", ".NET Framework 3.5", good_enabled=True)

def check_feature_iis() -> Dict[str, Any]:
    return _sr._check_win_feature("IIS-WebServerRole", "IIS Web Server", good_enabled=False)

def check_feature_windows_fax_scan() -> Dict[str, Any]:
    return _sr._check_win_feature("Printing-Fax-Features", "Windows Fax & Scan", good_enabled=False)

def check_feature_simple_tcpip() -> Dict[str, Any]:
    return _sr._check_win_feature("SimpleTCP", "Simple TCP/IP Services", good_enabled=False)

def check_feature_legacy_components() -> Dict[str, Any]:
    return _sr._check_win_feature("LegacyComponents", "Legacy Components", good_enabled=False)

def check_feature_direct_play() -> Dict[str, Any]:
    return _sr._check_win_feature("DirectPlay", "DirectPlay", good_enabled=False)


# ═══════════════════════════════════════════════════════════════════════════════
# CATEGORY H — MISCELLANEOUS CHECKS (10)
# ═══════════════════════════════════════════════════════════════════════════════

def check_disk_cleanup_state() -> Dict[str, Any]:
    try:
        details = []
        rc, out, _ = _sr._ps("Get-Command cleanmgr.exe -ErrorAction SilentlyContinue", timeout=10)
        cleanmgr_available = rc == 0
        details.append(("Disk Cleanup (cleanmgr)", "Available" if cleanmgr_available else "Not found"))
        val = _sr._reg_read(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy",
                        "01", "REG_DWORD")
        if val is not None:
            sense_on = val == 1
            details.append(("Storage Sense", "On" if sense_on else "Off"))
        else:
            sense_on = None
            details.append(("Storage Sense", "Not configured"))
        if cleanmgr_available:
            return {"status": "Available", "color": "green", "details": details, "enabled": True}
        return {"status": "Limited", "color": "amber", "details": details, "enabled": False}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_disk_cleanup_state", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Disk Cleanup", f"Check failed: {exc}")]}

def check_system_restore_disks() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._cmd_run(["vssadmin", "list", "shadowstorage"], timeout=20)
        if rc != 0:
            return {"status": "N/A (not elevated?)", "color": "amber",
                    "details": [("Shadow Storage", "Could not query")]}
        details = []
        used_total = 0
        for line in out.splitlines():
            if "Used Shadow Copy Storage space" in line:
                try:
                    pct_str = line.split("(")[-1].split("%")[0].strip()
                    used_total = float(pct_str)
                except Exception:
                    logger.warning("Ignored Exception parsing vssadmin output", exc_info=True)
        if used_total > 0:
            details.append(("Shadow Storage Used", f"{used_total:.1f}%"))
            color = "green" if used_total < 50 else ("amber" if used_total < 80 else "red")
            return {"status": f"{used_total:.1f}% used", "color": color, "details": details, "enabled": True}
        details.append(("Shadow Storage", "0% used"))
        return {"status": "0% used", "color": "green", "details": details, "enabled": True}
    except Exception as exc:
        logger.warning("%s: check failed", "check_system_restore_disks", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("System Restore", f"Check failed: {exc}")]}

def check_hibernation() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._cmd_run(["powercfg", "/hibernate"], timeout=15)
        if rc != 0:
            return {"status": "N/A", "color": "amber",
                    "details": [("Hibernation", f"Query returned code {rc}")], "enabled": False}
        details = []
        # powercfg /hibernate alone returns status; /availoffsets shows more
        rc2, out2, _ = _sr._cmd_run(["powercfg", "/a"], timeout=15)
        hibernate_available = "hibernate" in out2.lower() if out2 else False
        details.append(("Hibernation Available", "Yes" if hibernate_available else "No"))
        if hibernate_available:
            rc3, out3, _ = _sr._cmd_run(["powercfg", "/hibernate", "on"], timeout=10)
            details.append(("Hibernation Status", "Enabled"))
            return {"status": "Enabled", "color": "amber", "details": details, "enabled": True}
        return {"status": "Disabled / Not Available", "color": "green", "details": details, "enabled": False}
    except Exception as exc:
        logger.warning("%s: check failed", "check_hibernation", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Hibernation", f"Check failed: {exc}")]}

# Reports "Not Configured" (not Enabled/Disabled) when HiberbootEnabled is absent, because an
# absent value means the Windows default applies and that default differs by build.
def check_fast_startup() -> Dict[str, Any]:
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
        val = _sr._reg_read(key, "HiberbootEnabled")
        if val is None:
            return {"status": "Not Configured", "color": "amber",
                    "details": [("Fast Startup", "Not set (default enabled)")], "enabled": True}
        enabled = val == 1
        return {"status": "Enabled" if enabled else "Disabled",
                "color": "green" if not enabled else "amber",
                "details": [("Fast Startup", "On" if enabled else "Off")], "enabled": enabled}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_fast_startup", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Fast Startup", f"Check failed: {exc}")]}

def check_core_isolation_summary() -> Dict[str, Any]:
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
        val = _sr._reg_read(key, "Enabled")
        if val is None:
            return {"status": "Not Configured", "color": "amber",
                    "details": [("Core Isolation", "No registry entry")], "enabled": False}
        enabled = val == 1
        return {"status": "Enabled" if enabled else "Disabled",
                "color": "green" if enabled else "red",
                "details": [("Core Isolation / Memory Integrity", "On" if enabled else "Off")], "enabled": enabled}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_core_isolation_summary", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Core Isolation", f"Check failed: {exc}")]}

def check_memory_integrity_registry() -> Dict[str, Any]:
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
        val = _sr._reg_read(key, "Enabled")
        if val is None:
            return {"status": "Not Configured", "color": "amber",
                    "details": [("Memory Integrity", "No registry policy")], "enabled": False}
        enabled = val == 1
        return {"status": "Enabled" if enabled else "Disabled",
                "color": "green" if enabled else "red",
                "details": [("HypervisorEnforcedCodeIntegrity\\Enabled", str(val))], "enabled": enabled}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_memory_integrity_registry", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Memory Integrity", f"Check failed: {exc}")]}

def check_vulnerable_driver_blocklist() -> Dict[str, Any]:
    """Read Microsoft Vulnerable Driver Blocklist state without elevation.

    Stored under HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config
    VulnerableDriverBlocklistEnable (DWORD).
    """
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable")
        if val == 1:
            return {
                "status": "Enabled",
                "color": "green",
                "details": [("Vulnerable Driver Blocklist", "Enabled — kernel blocks known vulnerable drivers")],
                "enabled": True,
            }
        return {
            "status": "Disabled",
            "color": "red",
            "details": [("Vulnerable Driver Blocklist", "Disabled — system vulnerable to BYOVD exploits")],
            "enabled": False,
        }
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_vulnerable_driver_blocklist", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Vulnerable Driver Blocklist", f"Check failed: {exc}")]}
