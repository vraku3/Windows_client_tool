"""OS hardening readers: USB, PowerShell, credentials, isolation, audit, TPM, updates, BitLocker.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
import json
import os
import winreg
from typing import Any, Dict

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger
from ..security_reader import (  # noqa: F401
    NEEDS_ADMIN,
    RegistryReadError,
    _HIVES,
)


def check_usb_storage() -> Dict[str, Any]:
    """Whether Windows will mount a USB mass-storage device at all.

    `Start` under the USBSTOR driver's own service key is the same value
    `sc config USBSTOR start=` writes: 3 lets it load on demand (the
    out-of-box default, since Windows 2000/XP), 4 disables it -- Explorer
    never sees the drive at all, not even to show it as inaccessible. This
    is the standard data-exfiltration/BadUSB control, distinct from
    `check_autorun` (which only stops autorun.inf from firing on media
    Windows already mounted).

    Measured live on this machine 2026-09-29, unelevated: Start=3, i.e. USB
    storage is allowed -- the Windows default, not itself a finding.

    `enabled` follows the same polarity as `check_autorun`: True means "USB
    storage CAN be used" (the permissive/bad state), so the catalog's
    `desired=False` asks for it to be blocked.
    """
    key = r"HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR"
    hive_name, _, sub = key.partition("\\")
    hive = _HIVES.get(hive_name.upper())
    try:
        with winreg.OpenKey(hive, sub) as handle:
            start, _ = winreg.QueryValueEx(handle, "Start")
    except FileNotFoundError:
        # USBSTOR not existing at all would mean no USB mass-storage class
        # driver is installed on this machine -- unusual enough that it is
        # reported as a definite state (nothing to block) rather than
        # guessed at.
        return {"status": "Not Found", "color": "green", "available": True,
                "enabled": False,
                "details": [("USBSTOR", "Service key not present")]}
    except PermissionError as exc:
        logger.warning("check_usb_storage: access denied reading Start: %s",
                        exc)
        return {"status": "Unknown", "color": "amber", "available": False,
                "details": [("USBSTOR", "Access denied reading Start value")]}
    except OSError as exc:
        logger.warning("check_usb_storage: registry read failed: %s", exc)
        return {"status": "Unknown", "color": "amber", "available": False,
                "details": [("USBSTOR", f"Could not read: {exc}")]}
    blocked = start == 4
    return {
        "status": "Blocked" if blocked else "Allowed",
        "color": "green" if blocked else "amber",
        "available": True, "enabled": not blocked,
        "details": [("USBSTOR Start", str(start)),
                     ("USB Mass Storage",
                      "Blocked -- drives will not mount" if blocked
                      else "Allowed -- any USB drive can be read/written")],
    }


# ═══════════════════════════════════════════════════════════════════════════════
# CATEGORY C — SYSTEM HARDENING (16 checks)
# ═══════════════════════════════════════════════════════════════════════════════

def check_powershell_v2() -> Dict[str, Any]:
    try:
        features = snapshots.optional_features()
        reason = snapshots.unavailable("optional_features")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("PowerShell v2", f"Could not read: {reason}")]}
        state = features.get("microsoftwindowspowershellv2root")
        if state is None:
            return {"status": "Not Installed", "color": "green", "available": True,
                    "details": [("PowerShell v2", "Not present")], "enabled": False}
        enabled = "Enabled" in state
        return {"status": "Enabled" if enabled else "Disabled",
                "color": "red" if enabled else "green", "available": True,
                "details": [("PowerShell v2 Engine", "Enabled (downgrade risk)" if enabled else "Disabled")],
                "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_powershell_v2", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_ps_constrained_lang() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._ps("$ExecutionContext.SessionState.LanguageMode", timeout=10)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "details": [("Language Mode", "Could not query")]}
        mode = out.strip()
        constrained = mode == "ConstrainedLanguage"
        return {"status": mode, "color": "green" if constrained else "amber",
                "details": [("PS Language Mode", mode)]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_ps_constrained_lang", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_ps_execution_policy() -> Dict[str, Any]:
    """The machine's execution policy, not this process's.

    `Get-ExecutionPolicy` with no scope returns the EFFECTIVE policy of the
    shell it runs in. Run from a launcher started with -ExecutionPolicy
    Bypass, this reported "Bypass" -- a fact about its own launcher. The
    control writes LocalMachine, so LocalMachine is what must be read back.
    """
    try:
        rc, out, _ = _sr._ps("Get-ExecutionPolicy -Scope LocalMachine", timeout=10)
        if rc != 0 or not out or not out.strip():
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Execution Policy", "Could not read")]}
        policy = out.strip()
        color = ("green" if "Restricted" in policy or "AllSigned" in policy
                 else ("amber" if "RemoteSigned" in policy else "red"))
        return {"status": policy, "color": color, "available": True,
                "policy": policy,
                "details": [("PowerShell Execution Policy (LocalMachine)",
                             policy)]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_ps_execution_policy", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_ps_script_block_logging() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging")
        if val == 1:
            return {"status": "Enabled", "color": "green",
                    "details": [("Script Block Logging", "On")], "enabled": True}
        return {"status": "Disabled", "color": "red",
                "details": [("Script Block Logging", "Off")], "enabled": False}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_ps_script_block_logging", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_ps_transcription() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableTranscripting")
        if val == 1:
            return {"status": "Enabled", "color": "green",
                    "details": [("PS Transcription", "On")], "enabled": True}
        return {"status": "Disabled", "color": "amber",
                "details": [("PS Transcription", "Off (not configured)")], "enabled": False}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_ps_transcription", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_wdigest() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
        if val is None:
            # Absent is the SECURE state on 8.1 and later: WDigest does
            # not cache plaintext unless this value turns it back on.
            return {"status": "Not Configured (secure default)",
                    "color": "green", "available": True,
                    "enabled": False,
                    "details": [("WDigest", "Key not present")]}
        if val == 0:
            return {"status": "Disabled (secure)", "color": "green",
                    "available": True,
                    "details": [("WDigest Caching", "Off — credentials not cached")], "enabled": False}
        return {"status": "Enabled (insecure)", "color": "red",
                "available": True,
                "details": [("WDigest Caching", "On — credentials cached")], "enabled": True}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_wdigest", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_cached_logons() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "CachedLogonsCount", "REG_SZ")
        if val is None:
            return {"status": "10 (default)", "color": "amber",
                    "available": True, "count": 10,
                    "details": [("Cached Logons", "Default: 10")]}
        count = int(val) if str(val).isdigit() else 10
        color = "green" if count <= 2 else ("amber" if count <= 10 else "red")
        return {"status": f"{count} cached logons", "color": color,
                "available": True, "count": count,
                "details": [("Cached Logon Count", str(count))]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_cached_logons", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_account_lockout() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._cmd_run(["net", "accounts"], timeout=15)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "details": [("Account Lockout", "Could not query")]}
        threshold = "Never"
        for line in out.splitlines():
            if "Lockout threshold" in line:
                threshold = line.split(":", 1)[-1].strip()
        if threshold.lower() == "never":
            return {"status": "Never (disabled)", "color": "red",
                    "details": [("Lockout Threshold", "Never — brute-force risk")], "enabled": False}
        return {"status": f"{threshold} attempts", "color": "green",
                "details": [("Lockout Threshold", threshold)], "enabled": True}
    except Exception as exc:
        logger.warning("%s: check failed", "check_account_lockout", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_password_min_length() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._cmd_run(["net", "accounts"], timeout=15)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber",
                    "available": False,
                    "details": [("Password Min Length", "Unknown")]}
        min_len = 0
        for line in out.splitlines():
            if "Minimum password length" in line:
                raw = line.split(":", 1)[-1].strip()
                min_len = int(raw) if raw.isdigit() else 0
        color = "green" if min_len >= 14 else ("amber" if min_len >= 8 else "red")
        return {"status": f"{min_len} chars", "color": color,
                "available": True, "length": min_len,
                "details": [("Minimum Password Length", str(min_len))]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_password_min_length", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_pagefile_clear() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "ClearPageFileAtShutdown")
        if val == 1:
            return {"status": "Enabled", "color": "green",
                    "details": [("Pagefile Clear", "On — wiped on restart")], "enabled": True}
        return {"status": "Disabled", "color": "amber",
                "details": [("Pagefile Clear", "Off — data may persist")], "enabled": False}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_pagefile_clear", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_ctrl_alt_del() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DisableCAD")
        if val == 0:
            return {"status": "Required", "color": "green",
                    "details": [("Ctrl+Alt+Del", "Required for logon")], "enabled": True}
        elif val == 1:
            return {"status": "Not Required", "color": "amber",
                    "details": [("Ctrl+Alt+Del", "Not required")], "enabled": False}
        # Not configured means CAD is not required at the logon screen,
        # which is Windows' default outside a domain.
        return {"status": "Not Configured", "color": "amber",
                "available": True, "enabled": False,
                "details": [("Ctrl+Alt+Del", "Not configured")]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_ctrl_alt_del", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

# ═══════════════════════════════════════════════════════════════════════════════
# CATEGORY D — FEATURES & MISC (12 checks)
# ═══════════════════════════════════════════════════════════════════════════════

def check_sandbox() -> Dict[str, Any]:
    try:
        features = snapshots.optional_features()
        reason = snapshots.unavailable("optional_features")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Sandbox", f"Could not read: {reason}")]}
        state = features.get("containers-disposableclientvm")
        if state is None:
            return {"status": "Not Installed", "color": "amber", "available": True,
                    "details": [("Sandbox", "Feature not present")], "enabled": False}
        enabled = "Enabled" in state
        return {"status": "Enabled" if enabled else "Disabled",
                "color": "green" if enabled else "amber", "available": True,
                "details": [("Windows Sandbox", state)], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_sandbox", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_hyperv() -> Dict[str, Any]:
    try:
        features = snapshots.optional_features()
        reason = snapshots.unavailable("optional_features")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Hyper-V", f"Could not read: {reason}")]}
        state = features.get("microsoft-hyper-v-all")
        if state is None:
            return {"status": "Not Installed", "color": "amber", "available": True,
                    "details": [("Hyper-V", "Feature not present")], "enabled": False}
        enabled = "Enabled" in state
        return {"status": "Enabled" if enabled else "Disabled",
                "color": "green" if enabled else "amber", "available": True,
                "details": [("Hyper-V Platform", state)], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_hyperv", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_wsl() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._cmd_run(["wsl", "--status"], timeout=20)
        if rc != 0:
            return {"status": "Not Installed", "color": "amber",
                    "details": [("WSL", "Not installed")], "enabled": False}
        details = [("WSL", "Installed")]
        for line in out.splitlines():
            if ":" in line:
                k, v = line.strip().split(":", 1)
                details.append((k.strip(), v.strip()))
        v2 = any("version: 2" in line.lower() or "wsl2" in line.lower() for line in out.splitlines())
        return {"status": "Installed (WSL2)" if v2 else "Installed",
                "color": "green", "details": details, "enabled": True}
    except FileNotFoundError:
        return {"status": "Not Installed", "color": "amber",
                "details": [("WSL", "Not installed")], "enabled": False}
    except Exception as exc:
        logger.warning("%s: check failed", "check_wsl", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_audit_policy() -> Dict[str, Any]:
    """How many audit subcategories are recording anything.

    auditpol prints one line per subcategory ending in Success, Failure,
    "Success and Failure" or "No Auditing". The word "Enabled" never appears
    in its output, and counting lines that contained it therefore counted
    zero on every machine and rendered "No Categories Enabled" in red -- on
    this one, elevated, 12 of 60 subcategories are auditing.
    """
    try:
        rc, out, _ = _sr._cmd_run(["auditpol", "/get", "/category:*"], timeout=30)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Audit Policy",
                                 "auditpol needs administrator rights")]}
        subcategories = [line for line in out.splitlines()
                         if line.startswith("  ") and line.strip()]
        audited = [line for line in subcategories
                   if "No Auditing" not in line]
        total = len(subcategories)
        count = len(audited)
        if count == 0:
            color, status = "red", "Nothing is audited"
        elif count < 10:
            color, status = "amber", f"{count} of {total} subcategories audited"
        else:
            color, status = "green", f"{count} of {total} subcategories audited"
        return {"status": status, "color": color, "available": True,
                "audited": count, "total": total, "enabled": count > 0,
                "details": [("Subcategories auditing", f"{count} of {total}")]
                           + [(line.strip()[:38].strip(), line.strip()[38:].strip())
                              for line in audited[:8]]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_audit_policy", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_tpm_details() -> Dict[str, Any]:
    """TPM state, or an honest refusal — never a claim about absent hardware.

    `Get-Tpm` needs administrator rights and, unelevated, **exits 0** while
    answering `{"TpmPresent":null,"TpmReady":null,"TpmEnabled":null}`. The
    `rc != 0` guard therefore never fired, and `bool(None)` is `False`, so a
    refusal came out as a red "No TPM — Not present" on a machine whose TPM 2.0
    was confirmed elevated on 2026-08-22. A check that could not run is
    Unknown, not False; `rc` is not a success signal for this cmdlet.
    """
    try:
        rc, out, _ = _sr._ps("Get-Tpm | Select TpmPresent, TpmReady, TpmEnabled | ConvertTo-Json -Compress", timeout=15)
        if rc != 0 or not out:
            return {"status": f"Unknown — {NEEDS_ADMIN}", "color": "amber",
                    "details": [("TPM", NEEDS_ADMIN)]}
        data = json.loads(out)
        present = data.get("TpmPresent")
        if present is None:
            return {"status": f"Unknown — {NEEDS_ADMIN}", "color": "amber",
                    "details": [("TPM", NEEDS_ADMIN)]}
        ready = bool(data.get("TpmReady", False))
        enabled = bool(data.get("TpmEnabled", False))
        if not present:
            return {"status": "No TPM", "color": "red", "details": [("TPM", "Not present")]}
        return {"status": "Ready" if ready else "Present (not ready)", "color": "green" if ready else "amber",
                "details": [("TPM Ready", str(ready)), ("TPM Enabled", str(enabled))], "enabled": ready}
    except Exception as exc:
        logger.warning("%s: check failed", "check_tpm_details", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_bios_mode() -> Dict[str, Any]:
    try:
        from core.windows_utils import system_root
        uefi = os.path.exists(os.path.join(system_root(), "System32", "winload.efi"))
        return {"status": "UEFI" if uefi else "Legacy BIOS",
                "color": "green" if uefi else "amber",
                "details": [("Firmware", "UEFI" if uefi else "Legacy")], "enabled": uefi}
    except Exception as exc:
        logger.warning("%s: check failed", "check_bios_mode", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_test_signing() -> Dict[str, Any]:
    """Whether the boot configuration allows test-signed drivers.

    This used to be `"testsigning" in out and "yes" in out`, matched against
    the WHOLE of bcdedit's output -- and `recoveryenabled Yes` is on nearly
    every machine, so an explicit `testsigning No` rendered as a red
    "Enabled (DANGER)". The flag's own line is what decides.
    """
    try:
        rc, out, err = _sr._cmd_run(["bcdedit", "/enum"], timeout=15)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Test Signing",
                                 "bcdedit needs administrator rights")]}
        value = None
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].lower() == "testsigning":
                value = parts[1].lower()
                break
        if value is None:
            # bcdedit omits the flag entirely when it has never been set,
            # which is Windows' default: off.
            return {"status": "Disabled (not set)", "color": "green",
                    "available": True, "enabled": False,
                    "details": [("Test Signing", "Not present in the BCD")]}
        on = value == "yes"
        return {"status": "Enabled (DANGER)" if on else "Disabled",
                "color": "red" if on else "green",
                "available": True, "enabled": on,
                "details": [("Test Signing",
                             "On, unsigned drivers may load" if on else "Off")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_test_signing", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_windows_version() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._ps("Get-ComputerInfo -Property OsBuildNumber | Select OsBuildNumber | ConvertTo-Json -Compress", timeout=20)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "details": [("Version", "Unknown")]}
        data = json.loads(out)
        build = str(data.get("OsBuildNumber", "?"))
        return {"status": f"Build {build}", "color": "green",
                "details": [("OS Build", build)]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_windows_version", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_wu_service() -> Dict[str, Any]:
    """The Windows Update service.

    It is trigger-started, so "Stopped" is its normal state and only
    "Disabled" is a finding -- which is why this carries `disabled` as well as
    `enabled`, and why the catalog control compares against `disabled`.
    """
    try:
        services = snapshots.service_states()
        reason = snapshots.unavailable("service_states")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("WU Service", f"Could not read: {reason}")]}
        info = services.get("wuauserv")
        if info is None:
            return {"status": "Service Not Found", "color": "red",
                    "available": True, "enabled": False, "disabled": True,
                    "details": [("WU Service", "Not found")]}
        facts = _sr._service_facts(info)
        return {"status": facts["status_label"],
                "color": "red" if facts["disabled"] else "green",
                "available": True, "enabled": facts["running"],
                "disabled": facts["disabled"],
                "start_type": facts["start_label"],
                "details": [("Windows Update Service", facts["status_label"]),
                            ("Start Type", facts["start_label"])]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_wu_service", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_wu_auto_update() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "AUOptions")
        if val is None:
            return {"status": "Default (auto-install)", "color": "green",
                    "details": [("Auto Update", "Default policy")]}
        labels = {2: "Notify before download", 3: "Auto download, notify",
                  4: "Auto install", 5: "Admin chooses"}
        label = labels.get(val, f"Unknown ({val})")
        return {"status": label, "color": "green" if val in (3, 4) else "amber",
                "details": [("Auto Update Policy", label)]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_wu_auto_update", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_dump_encryption() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl", "EncryptionEnabled")
        if val is None:
            return {"status": "Not Supported", "color": "amber",
                    "details": [("Crash Dump Encryption", "Feature not present")]}
        return {"status": "Enabled" if val == 1 else "Disabled",
                "color": "green" if val == 1 else "amber",
                "details": [("Crash Dump Encryption", "On" if val == 1 else "Off")], "enabled": val == 1}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_dump_encryption", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

#: Get-BitLockerVolume serialises these as INTEGERS too, and the card used to
#: render them literally: "Drive C:  0 (0)".
_BITLOCKER_VOLUME_STATUS = {0: "Fully Decrypted", 1: "Fully Encrypted",
                            2: "Encryption In Progress",
                            3: "Decryption In Progress",
                            4: "Encryption Suspended",
                            5: "Decryption Suspended"}
_BITLOCKER_METHODS = {0: "None", 1: "AES 128 with Diffuser",
                      2: "AES 256 with Diffuser", 3: "AES 128", 4: "AES 256",
                      5: "Hardware Encryption", 6: "XTS-AES 128",
                      7: "XTS-AES 256"}


def _bitlocker_label(table: Dict[int, str], raw) -> str:
    if isinstance(raw, str) and not raw.isdigit():
        return raw
    try:
        return table.get(int(raw), f"Unknown ({raw})")
    except (TypeError, ValueError):
        return str(raw)


def check_bitlocker_encryption() -> Dict[str, Any]:
    if not _sr.is_admin():
        # Get-BitLockerVolume takes a measured 5.41s to refuse an ordinary
        # user — and refuses by exiting 0 with empty stdout, so the wait buys
        # nothing but the answer we already have.
        return {"status": NEEDS_ADMIN, "color": "amber", "available": False,
                "details": [("BitLocker", NEEDS_ADMIN)]}
    try:
        rc, out, err = _sr._ps("Get-BitLockerVolume | Select MountPoint,EncryptionMethod,VolumeStatus,ProtectionStatus | ConvertTo-Json -Compress", timeout=30)
        # Refused, this cmdlet ALSO exits 0: empty stdout and
        # "Get-CimInstance : Access denied" on stderr. An empty answer from a
        # query that was not allowed to run is not an absence of volumes.
        if "access denied" in (err or "").lower():
            return {"status": NEEDS_ADMIN, "color": "amber", "available": False,
                    "details": [("BitLocker", NEEDS_ADMIN)]}
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("BitLocker", "No answer from Get-BitLockerVolume")]}
        data = json.loads(out) if out.strip().startswith("[") else [json.loads(out)]
        details, c_protected = [], False
        for vol in data:
            mp = vol.get("MountPoint", "?")
            method = _sr._bitlocker_label(_BITLOCKER_METHODS,
                                      vol.get("EncryptionMethod"))
            vstat = _sr._bitlocker_label(_BITLOCKER_VOLUME_STATUS,
                                     vol.get("VolumeStatus"))
            prot = vol.get("ProtectionStatus", 0)
            details.append((f"Drive {mp}", f"{vstat} ({method})"))
            if str(mp).upper() == "C:" and prot == 1:
                c_protected = True
        return {"status": "C: Protected" if c_protected else "C: Not Protected",
                "color": "green" if c_protected else "red",
                "available": True, "enabled": c_protected, "details": details}
    except Exception as exc:
        logger.warning("%s: check failed", "check_bitlocker_encryption", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}
