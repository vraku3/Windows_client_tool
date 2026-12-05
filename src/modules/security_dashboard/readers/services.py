"""Per-service status cards and toggles, and sharing/remote-desktop switches.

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
# BONUS BATCH — Services, Network Toggles, Account Security (~40 functions)
# ═══════════════════════════════════════════════════════════════════════════════

#: `Get-Service | ConvertTo-Json` serialises both enums as INTEGERS, so the
#: snapshot carries numbers and every reader below used to hand them straight
#: to the card -- "Windows Update Service: 1" -- and, because only Automatic
#: was ever tested for, called a DISABLED service "Manual".
_SERVICE_STATUS_LABELS = {1: "Stopped", 2: "Start Pending", 3: "Stop Pending",
                          4: "Running", 5: "Continue Pending",
                          6: "Pause Pending", 7: "Paused"}
_SERVICE_START_LABELS = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual",
                         4: "Disabled"}


def _service_status_label(raw) -> str:
    """"Running" / "Stopped" / ... from either the number or the name."""
    try:
        return _SERVICE_STATUS_LABELS.get(int(raw), f"Unknown ({raw})")
    except (TypeError, ValueError):
        return str(raw or "Unknown")


def _service_start_label(raw) -> str:
    try:
        return _SERVICE_START_LABELS.get(int(raw), f"Unknown ({raw})")
    except (TypeError, ValueError):
        return str(raw or "Unknown")


def _service_facts(info: Dict[str, Any]) -> Dict[str, Any]:
    """(status label, start-type label, running, disabled) for one service."""
    status = _sr._service_status_label(info.get("status"))
    start = _sr._service_start_label(info.get("start_type"))
    return {"status_label": status, "start_label": start,
            "running": status == "Running", "disabled": start == "Disabled"}


def _svc_check(name: str, label: str, running_bad: bool = True) -> Dict[str, Any]:
    try:
        services = snapshots.service_states()
        reason = snapshots.unavailable("service_states")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [(label, f"Could not read: {reason}")]}
        info = services.get(name.lower())
        if info is None:
            return {"status": "Not Found", "color": "green", "available": True,
                    "details": [(label, "Not found")], "enabled": False,
                    "disabled": True}
        facts = _sr._service_facts(info)
        running, auto = facts["running"], facts["start_label"] == "Automatic"
        if running_bad:
            color = "red" if running else ("amber" if auto else "green")
        else:
            color = "green" if running else ("amber" if auto else "red")
        return {"status": facts["status_label"], "color": color,
                "available": True, "enabled": running,
                "disabled": facts["disabled"],
                "start_type": facts["start_label"],
                "details": [(label, f"{facts['status_label']} "
                                    f"({facts['start_label']} start)")]}
    except Exception as exc:
        logger.warning("%s: check failed", "_svc_check", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [(label, f"Check failed: {exc}")]}

def _svc_toggle(name: str, label: str, enabled: bool) -> Dict[str, Any]:
    before = _sr._svc_check(name, label, running_bad=True)
    start_type = "Automatic" if enabled else "Disabled"
    try:
        rc, out, err = _sr._ps(f"Set-Service {name} -StartupType {start_type} -ErrorAction Stop 2>&1; if($?){{'SUCCESS'}}else{{$Error[0]}}", timeout=20)
        ok = "SUCCESS" in (out or "")
        return {"success": ok, "message": f"{label} set to {start_type}" if ok else (err or out or "Failed"),
                "before_value": before.get("enabled"), "after_value": enabled,
                "action": "enable" if enabled else "disable"}
    except Exception as ex:
        return {"success": False, "message": str(ex), "before_value": before.get("enabled"),
                "after_value": before.get("enabled"), "action": "enable" if enabled else "disable"}

def check_service_print_spooler(): return _sr._svc_check("Spooler", "Print Spooler", running_bad=True)
# Dnscache (DNS Client) must be running -- stopping it breaks name resolution, so running is good.
def check_service_dnscache(): return _sr._svc_check("Dnscache", "DNS Client", running_bad=False)
# Dhcp (DHCP Client) must be running -- stopping it breaks IP lease renewal, so running is good.
def check_service_dhcp(): return _sr._svc_check("Dhcp", "DHCP Client", running_bad=False)
# WSearch: polarity retained as-was (both original definitions agreed on running_bad=True) --
# the security verdict is the catalog's to make, not this reader's; see task-1-report.md.
def check_service_wsearch(): return _sr._svc_check("WSearch", "Windows Search", running_bad=True)
# SysMain: polarity retained as-was, same reasoning as WSearch above -- catalog decides desired=None.
def check_service_sysmain(): return _sr._svc_check("SysMain", "SysMain (Superfetch)", running_bad=True)
# Fax should be stopped -- legacy service, unnecessary attack surface, so running is bad.
def check_service_fax(): return _sr._svc_check("Fax", "Fax Service", running_bad=True)
# XboxNetApiSvc should be stopped on a non-gaming/managed machine, so running is bad.
def check_service_xbox_live(): return _sr._svc_check("XboxNetApiSvc", "Xbox Networking", running_bad=True)
def check_service_diagtrack(): return _sr._svc_check("DiagTrack", "Diagnostics Tracking", running_bad=True)
# WpnService (push notifications) stopped is the hardened state, so running is bad.
def check_service_wpn(): return _sr._svc_check("WpnService", "Push Notifications", running_bad=True)
def check_service_mapsbroker(): return _sr._svc_check("MapsBroker", "Maps Broker", running_bad=True)
# fdPHost (function discovery) should be stopped on an untrusted network, so running is bad.
def check_service_fdphost(): return _sr._svc_check("fdPHost", "Function Discovery", running_bad=True)
# WebClient (WebDAV) should be stopped -- a known lateral-movement path, so running is bad.
def check_service_webclient(): return _sr._svc_check("WebClient", "WebClient", running_bad=True)
def check_service_bthserv(): return _sr._svc_check("bthserv", "Bluetooth", running_bad=True)
def check_service_snmp(): return _sr._svc_check("SNMP", "SNMP Service", running_bad=True)
def check_service_upnp(): return _sr._svc_check("upnphost", "UPnP Device Host", running_bad=True)

def check_service_defender_status():
    try:
        services = snapshots.service_states()
        reason = snapshots.unavailable("service_states")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("WinDefend", f"Could not read: {reason}")]}
        info = services.get("windefend")
        if info is None:
            return {"status": "Not Found", "color": "red", "available": True,
                    "details": [("WinDefend", "Not found!")], "enabled": False}
        status_val = info.get("status")
        running = "Running" in str(status_val or "") or status_val == 4
        return {"status": "Running" if running else "Stopped", "color": "green" if running else "red",
                "available": True,
                "details": [("Defender Service", "Running" if running else "Stopped")], "enabled": running}
    except Exception as exc:
        logger.warning("%s: check failed", "check_service_defender_status", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("WinDefend", f"Check failed: {exc}")]}

# Service toggles live ~500 lines above as `def set_service_*`, using
# _set_service_startup. There used to be a second set of them here, as
# lambdas over _svc_toggle, which silently replaced three of the defs by
# being later in the file. The two are NOT equivalent: _set_service_startup
# reports before_value as the start-type string from
# snapshots.service_states(), _svc_toggle reports it as a bool, and which
# one a caller got was decided by file order rather than by intent.
# Nothing references any of them, so both sets were dead; the defs are kept
# because they return the shape the applier's revert path reads.

def set_remote_desktop(enabled: bool) -> Dict[str, Any]:
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"
    before_val = _sr._reg_read(key, "fDenyTSConnections")
    ok = _sr._reg_write(key, "fDenyTSConnections", 0 if enabled else 1)
    return {"success": ok, "message": f"RDP {'enabled' if enabled else 'disabled'}",
            "before_value": before_val, "after_value": 0 if enabled else 1,
            "action": "enable" if enabled else "disable"}

def set_network_discovery(enabled: bool) -> Dict[str, Any]:
    state = "yes" if enabled else "no"
    rc, out, err = _sr._cmd_run(["netsh", "advfirewall", "firewall", "set", "rule",
                              "group=\"Network Discovery\"", "new", f"enable={state}"], timeout=30)
    ok = rc == 0 and "error" not in (err or "").lower()
    return {"success": ok, "message": f"Network Discovery {'enabled' if enabled else 'disabled'}",
            "before_value": not enabled, "after_value": enabled,
            "action": "enable" if enabled else "disable"}

def set_file_sharing(enabled: bool) -> Dict[str, Any]:
    state = "yes" if enabled else "no"
    rc, out, err = _sr._cmd_run(["netsh", "advfirewall", "firewall", "set", "rule",
                              "group=\"File and Printer Sharing\"", "new", f"enable={state}"], timeout=30)
    ok = rc == 0
    return {"success": ok, "message": f"File Sharing {'enabled' if enabled else 'disabled'}",
            "before_value": not enabled, "after_value": enabled,
            "action": "enable" if enabled else "disable"}
