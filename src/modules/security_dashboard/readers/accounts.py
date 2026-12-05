"""Sign-in, screensaver, time and event-log-size readers and toggles.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
import json
from typing import Any, Dict

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger
from ..security_reader import (  # noqa: F401
    RegistryReadError,
)


# Account checks
def check_guest_account() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._cmd_run(["net", "user", "guest"], timeout=10)
        if rc != 0:
            return {"status": "Not Found", "color": "green", "details": [("Guest", "Account not found")], "enabled": False}
        active = "Account active" in out and "Yes" in out
        return {"status": "Active" if active else "Inactive", "color": "red" if active else "green",
                "details": [("Guest Account", "Active" if active else "Disabled")], "enabled": active}
    except Exception as exc:
        logger.warning("%s: check failed", "check_guest_account", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Guest", f"Check failed: {exc}")]}

def check_autologon() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon", "REG_SZ")
        # `val and ...` is None when the value is absent, not False, so
        # a machine with no auto-logon reported "could not look".
        active = bool(val is not None and str(val) != "0")
        return {"status": "Enabled" if active else "Disabled", "color": "red" if active else "green",
                "details": [("Auto Logon", "On (security risk)" if active else "Off")],
                "available": True, "enabled": active}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_autologon", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("AutoLogon", f"Check failed: {exc}")]}

def check_last_username_hidden() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DontDisplayLastUserName")
        hidden = val == 1
        return {"status": "Hidden" if hidden else "Shown", "color": "green" if hidden else "amber",
                "details": [("Last Username", "Hidden on logon" if hidden else "Shown (less secure)")], "enabled": hidden}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_last_username_hidden", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_screensaver_secure() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKCU\Control Panel\Desktop", "ScreenSaverIsSecure", "REG_SZ")
        secure = bool(val is not None and str(val) == "1")
        return {"status": "Lock on resume" if secure else "No lock", "color": "green" if secure else "amber",
                "details": [("Screen Saver Lock",
                             "On" if secure else "Off (no lock on resume)")],
                "available": True, "enabled": secure}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_screensaver_secure", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_screensaver_active() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKCU\Control Panel\Desktop", "SCRNSAVE.EXE", "REG_SZ")
        if val and str(val).strip():
            return {"status": "Configured", "color": "green",
                    "available": True,
                    "details": [("Screen Saver", str(val)[:50])], "enabled": True}
        return {"status": "Not Configured", "color": "amber",
                "available": True,
                "details": [("Screen Saver", "None")], "enabled": False}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_screensaver_active", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_dns_servers() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._ps("Get-DnsClientServerAddress -AddressFamily IPv4 | Select -ExpandProperty ServerAddresses | ConvertTo-Json -Compress", timeout=15)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "details": [("DNS", "Could not query")]}
        servers = json.loads(out) if out.startswith("[") else [out.strip('"')]
        if isinstance(servers, str):
            servers = [servers]
        details = [("DNS Server", s) for s in servers[:3]]
        return {"status": f"{len(servers)} server(s)", "color": "green",
                "details": details or [("DNS", "DHCP-assigned")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_dns_servers", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_ntp_sync() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._cmd_run(["w32tm", "/query", "/status"], timeout=10)
        if rc != 0:
            return {"status": "Not Synced", "color": "amber", "details": [("NTP", "Could not query")]}
        source = ""
        for line in out.splitlines():
            if "Source:" in line:
                source = line.split(":", 1)[1].strip()
        if source:
            return {"status": f"Synced to {source}", "color": "green",
                    "details": [("NTP Source", source)]}
        return {"status": "Unknown", "color": "amber", "details": [("NTP", "No source found")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_ntp_sync", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

# Screen saver toggles
def set_screensaver_secure(enabled: bool) -> Dict[str, Any]:
    before = _sr._reg_read(r"HKCU\Control Panel\Desktop", "ScreenSaverIsSecure", "REG_SZ")
    ok = _sr._reg_write(r"HKCU\Control Panel\Desktop", "ScreenSaverIsSecure", "1" if enabled else "0", "REG_SZ")
    return {"success": ok, "message": f"Screen saver lock {'enabled' if enabled else 'disabled'}",
            "before_value": before, "after_value": "1" if enabled else "0",
            "action": "enable" if enabled else "disable"}

def set_last_username_hidden(enabled: bool) -> Dict[str, Any]:
    before = _sr._reg_read(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DontDisplayLastUserName")
    ok = _sr._reg_write(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DontDisplayLastUserName", 1 if enabled else 0)
    return {"success": ok, "message": f"Last username {'hidden' if enabled else 'shown'}",
            "before_value": before, "after_value": 1 if enabled else 0,
            "action": "enable" if enabled else "disable"}

# Log size checks
def _event_log_size(log: str, label: str, green_at: int) -> Dict[str, Any]:
    """Maximum size of one event log, in MB.

    Both callers used to ignore `rc` and fall back to `float(out or 0)`, so a
    refused or failed query rendered "0 MB" in red -- a verdict about the
    machine produced by a question that was never answered.
    """
    try:
        rc, out, err = _sr._ps(f"(Get-WinEvent -ListLog {log}).MaximumSizeInBytes / 1MB",
                           timeout=15)
        # `rc` is not the signal here: unelevated, this exits 0 and prints "0"
        # while putting "Attempted to perform an unauthorized operation" on
        # stderr, so the old reader called the Security log 0 MB and red.
        refused = snapshots._looks_refused(rc, out or "", err or "")
        if refused is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [(label, f"Could not read: {refused[:70]}")]}
        mb = float(out.strip())
        color = "green" if mb >= green_at else ("amber" if mb >= green_at / 2 else "red")
        return {"status": f"{mb:.0f} MB", "color": color, "available": True,
                "megabytes": int(mb),
                "details": [(label, f"{mb:.0f} MB")]}
    except Exception as exc:
        logger.warning("%s: check failed", "_event_log_size", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}


def check_security_log_size() -> Dict[str, Any]:
    return _sr._event_log_size("Security", "Security Log Max Size", 128)

def check_system_log_size() -> Dict[str, Any]:
    return _sr._event_log_size("System", "System Log Max Size", 64)
