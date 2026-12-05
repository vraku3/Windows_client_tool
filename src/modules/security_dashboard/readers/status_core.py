"""Read-only status checks behind the Overview tab and its first cards.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
import json
import logging
import winreg
from typing import Any, Dict, Optional

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger
from ..security_reader import (  # noqa: F401
    NEEDS_ADMIN,
    RegistryReadError,
)


# ── Read-Only Status Checks ────────────────────────────────────────────────

def check_defender() -> Dict[str, Any]:
    try:
        c = _sr._wmi_namespace(r"root\Microsoft\Windows\Defender")
        status_obj = c.MSFT_MpComputerStatus()[0]
        av_enabled = bool(status_obj.AntivirusEnabled)
        rt_enabled = bool(status_obj.RealTimeProtectionEnabled)
        version = str(status_obj.AMProductVersion or "")
        all_ok = av_enabled and rt_enabled
        return {
            "enabled": av_enabled, "real_time": rt_enabled,
            "version": version,
            "status": "Protected" if all_ok else ("Partial" if av_enabled else "Disabled"),
            "color": "green" if all_ok else ("amber" if av_enabled else "red"),
            "details": [
                ("AV Enabled", "Yes" if av_enabled else "No"),
                ("Real-Time Protection", "On" if rt_enabled else "Off"),
                ("Product Version", version),
            ]
        }
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_firewall() -> Dict[str, Any]:
    try:
        import win32com.client
        fw = win32com.client.Dispatch("HNetCfg.FwPolicy2")
        profile_names = {1: "Domain", 2: "Private", 4: "Public"}
        enabled = {}
        unread = {}
        for profile_type, name in profile_names.items():
            try:
                enabled[name] = bool(fw.FirewallEnabled(profile_type))
            except Exception as exc:
                # A refused read is not "Off": an unreadable profile used to
                # count as disabled and turn the card red.
                logger.warning("check_firewall: %s profile unreadable", name, exc_info=True)
                unread[name] = exc
        if unread:
            details = [(k, "On" if v else "Off") for k, v in enabled.items()]
            details += [(k, f"Could not read: {e}") for k, e in unread.items()]
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": details}
        all_on = all(enabled.values())
        any_on = any(enabled.values())
        return {
            "profiles": enabled,
            "status": "All On" if all_on else ("Partial" if any_on else "All Off"),
            "color": "green" if all_on else ("amber" if any_on else "red"),
            "details": [(k, "On" if v else "Off") for k, v in enabled.items()]
        }
    except Exception as e:
        logger.warning("check_firewall failed", exc_info=True)
        return {"status": f"Error: {e}", "color": "amber", "available": False,
                "details": [("Error", f"Could not read: {e}")]}


def check_bitlocker() -> Dict[str, Any]:
    try:
        c = _sr._wmi_namespace(r"root\cimv2\Security\MicrosoftVolumeEncryption")
        volumes = c.Win32_EncryptableVolume()
        details = []
        c_protected = None
        for vol in volumes:
            ps = int(vol.ProtectionStatus or 0)
            label = {0: "Unprotected", 1: "Protected", 2: "Unknown"}.get(ps, str(ps))
            drive = str(vol.DriveLetter or "?")
            details.append((drive, label))
            if drive.upper().startswith("C"):
                c_protected = (ps == 1)
        if c_protected is True:
            return {"status": "C: Protected", "color": "green", "details": details}
        elif c_protected is False:
            return {"status": "C: Unprotected", "color": "red", "details": details}
        return {"status": "Unknown", "color": "amber", "details": details}
    except Exception as e:
        # `available: False` is what stops read() falling through to
        # read_value, whose `"Protected" in status` test answered False --
        # "your system drive is NOT encrypted" -- for a reading nobody was
        # allowed to take. It is the only control of the 149 that did this.
        return {"status": _sr._wmi_failure_reason(e), "color": "amber",
                "available": False, "details": []}


def check_secure_boot_tpm() -> Dict[str, Any]:
    details = []
    # Secure Boot
    sb_ok = None
    try:
        rc, out, err = _sr._ps("Confirm-SecureBootUEFI", timeout=15)
        if "not supported" in (err or "").lower():
            details.append(("Secure Boot", "N/A (BIOS/Legacy)"))
        elif rc != 0:
            # The cmdlet needs administrator rights ("Unable to set proper
            # privileges. Access was denied."). A refusal to answer is not
            # evidence of legacy firmware — the registry knows, unelevated.
            # Only the cmdlet's own "not supported" (above) is evidence of
            # legacy firmware. Denied here plus no key leaves us genuinely
            # unable to tell, which is what we then say.
            from_registry = _sr._secure_boot_from_registry()
            if from_registry is None:
                details.append(("Secure Boot", f"Unknown — {NEEDS_ADMIN}"))
            else:
                details.append(
                    ("Secure Boot", "Enabled" if from_registry else "Disabled")
                )
                sb_ok = from_registry
        elif out.lower() == "true":
            details.append(("Secure Boot", "Enabled"))
            sb_ok = True
        else:
            details.append(("Secure Boot", "Disabled"))
            sb_ok = False
    except Exception as e:
        details.append(("Secure Boot", f"Error: {e}"))

    # TPM
    tpm_ok: Optional[bool] = None
    try:
        c = _sr._wmi_namespace(r"root\cimv2\Security\MicrosoftTpm")
        tpms = c.Win32_Tpm()
        if tpms:
            tpm = tpms[0]
            tpm_enabled = bool(tpm.IsEnabled_InitialValue)
            details.append(("TPM", "Enabled" if tpm_enabled else "Disabled"))
            tpm_ok = tpm_enabled
            # Try to get spec version
            try:
                spec_ver = str(tpm.SpecVersion or "")
                if spec_ver:
                    details.append(("TPM Version", spec_ver))
            except Exception:
                logger.warning("Ignored Exception reading TPM spec version", exc_info=True)
        else:
            details.append(("TPM", "Not Found"))
            tpm_ok = False
    except Exception as e:
        details.append(("TPM", _sr._wmi_failure_reason(e)))

    # A check that could not run is unknown, not failed. Scoring an
    # access-denied TPM query as "absent" put a red "Insecure" verdict on a
    # machine nobody had actually asked about.
    answered = [ok for ok in (sb_ok, tpm_ok) if ok is not None]
    all_ok = len(answered) == 2 and all(answered)
    any_ok = any(answered)
    unknown = len(answered) < 2

    if all_ok:
        status, color = "Secure", "green"
    elif any_ok:
        status, color = "Partial", "amber"
    elif unknown:
        status, color = "Unknown", "amber"
    else:
        status, color = "Insecure", "red"
    return {"status": status, "color": color, "details": details}


def check_uac() -> Dict[str, Any]:
    key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    try:
        enable_lua = _sr._reg_read(key, "EnableLUA")
        consent = _sr._reg_read(key, "ConsentPromptBehaviorAdmin")
        secure_desktop = _sr._reg_read(key, "PromptOnSecureDesktop")

        lua_on = enable_lua == 1
        details = [
            ("UAC Enabled", "Yes" if lua_on else "No"),
        ]

        if consent is not None:
            levels = {0: "Never notify (disabled)", 1: "Notify without dimming",
                      2: "Notify and dim desktop", 3: "Notify and dim (default)",
                      4: "Always notify (no auto-elevate)", 5: "Always notify (max)"}
            details.append(("Prompt Level", levels.get(consent, f"Unknown ({consent})")))
        if secure_desktop is not None:
            details.append(("Secure Desktop", "Yes" if secure_desktop == 1 else "No"))

        if lua_on:
            color, status = "green", "Enabled"
        elif lua_on is False:
            color, status = "red", "Disabled"
        else:
            color, status = "amber", "Unknown"
        return {"status": status, "color": color, "details": details, "enabled": lua_on}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_smartscreen() -> Dict[str, Any]:
    key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System"
    try:
        val = _sr._reg_read(key, "EnableSmartScreen")
        if val == 1:
            return {"status": "Enabled", "color": "green", "details": [("SmartScreen", "On")], "enabled": True}
        elif val == 0:
            return {"status": "Disabled", "color": "red", "details": [("SmartScreen", "Off")], "enabled": False}
        # Fallback: check Explorer key
        val2 = _sr._reg_read(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled", "REG_SZ")
        if val2:
            return {"status": val2, "color": "green" if "off" not in str(val2).lower() else "red",
                    "details": [("SmartScreen", val2)], "enabled": "off" not in str(val2).lower()}
        return {"status": "Not Configured", "color": "amber", "details": [("SmartScreen", "Not configured via policy")]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_hvci() -> Dict[str, Any]:
    """Hypervisor-enforced Code Integrity, as it is RUNNING right now.

    This returned no `enabled` and no `available` on any path, so a control
    bound to it could never read a value at all.
    """
    try:
        rc, out, err = _sr._ps(
            "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "
            r"root\Microsoft\Windows\DeviceGuard | "
            "Select-Object VirtualizationBasedSecurityStatus, RequiredSecurityProperties, "
            "AvailableSecurityProperties, SecurityServicesConfigured, SecurityServicesRunning | "
            "ConvertTo-Json -Compress", timeout=20
        )
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("HVCI / Memory Integrity",
                                 f"Could not read: {(err or '').strip()[:60]}")]}
        data = json.loads(out)
        vbs_status = data.get("VirtualizationBasedSecurityStatus", 0)
        vbs_map = {0: "Disabled", 1: "Enabled but not running",
                   2: "Enabled and running"}
        details = [("VBS Status", vbs_map.get(vbs_status, f"Unknown ({vbs_status})"))]
        # SecurityServicesRunning is a LIST of service ids in newer builds and
        # a bitmask in older ones. 2 is HVCI in both readings.
        running = data.get("SecurityServicesRunning", 0)
        if isinstance(running, list):
            hvci_on = 2 in running
        elif isinstance(running, int):
            hvci_on = bool(running & 2)
        else:
            hvci_on = False
        details.append(("HVCI / Memory Integrity", "On" if hvci_on else "Off"))
        if vbs_status >= 1 and hvci_on:
            status, color = "Protected", "green"
        elif vbs_status >= 1:
            status, color = "Partial (VBS on, HVCI off)", "amber"
        else:
            status, color = "Disabled", "red"
        return {"status": status, "color": color, "available": True,
                "enabled": hvci_on, "details": details}
    except Exception as exc:
        logger.warning("%s: check failed", "check_hvci", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("HVCI", f"Check failed: {exc}")]}


def is_credential_guard_licensed() -> bool:
    """Returns True if the current Windows edition is licensed for Credential Guard.

    Credential Guard requires Windows Enterprise, Education, IoT Enterprise, or Server.
    On Windows Professional and Home, Credential Guard is unlicensed and LsaSrv logs
    Event 6147 ("Credential Guard is configured to run, but is not licensed").
    """
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            edition, _ = winreg.QueryValueEx(k, "EditionID")
            ed_lower = str(edition).strip().lower()
            licensed_keywords = ("enterprise", "education", "server", "iotenterprise", "cloudedition")
            if any(kw in ed_lower for kw in licensed_keywords):
                return True
            return False
    except OSError as exc:
        logger.debug("Could not read EditionID for Credential Guard licensing: %s", exc)
        return True


def check_credential_guard() -> Dict[str, Any]:
    try:
        rc, out, err = _sr._ps(
            "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard | "
            "Select-Object SecurityServicesConfigured, SecurityServicesRunning | "
            "ConvertTo-Json -Compress", timeout=20
        )
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber",
                    "available": False,
                    "details": [("Credential Guard", "WMI unavailable")]}

        data = json.loads(out)
        sec_conf = data.get("SecurityServicesConfigured", 0)
        sec_run = data.get("SecurityServicesRunning", 0)
        cg_configured = 1 in (sec_conf if isinstance(sec_conf, list) else [sec_conf])
        cg_running = 1 in (sec_run if isinstance(sec_run, list) else [sec_run])

        if cg_running:
            return {"status": "Running", "color": "green",
                    "available": True, "enabled": True,
                    "details": [("Credential Guard", "Active")]}
        elif cg_configured:
            if not _sr.is_credential_guard_licensed():
                return {"status": "Configured (unlicensed)", "color": "amber",
                        "available": True, "enabled": False,
                        "details": [("Credential Guard", "Configured in policy/registry"),
                                    ("License", "Unlicensed on this Windows edition (requires Enterprise or Education)")]}
            return {"status": "Configured (needs reboot)", "color": "amber",
                    "available": True, "enabled": False,
                    "details": [("Credential Guard", "Configured, reboot required")]}
        return {"status": "Not Configured", "color": "amber",
                "available": True, "enabled": False,
                "details": [("Credential Guard", "Off")]}
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber",
                "details": [("Credential Guard", "Check failed")]}


def check_lsass_protection() -> Dict[str, Any]:
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
    try:
        val = _sr._reg_read(key, "RunAsPPL")
        if val in (None, 0):
            # Windows 11 22H2+ sets RunAsPPLBoot without necessarily populating RunAsPPL
            val_boot = _sr._reg_read(key, "RunAsPPLBoot")
            if val_boot in (1, 2):
                val = val_boot
        if val == 1:
            return {"status": "Protected", "color": "green",
                    "details": [("LSASS Protection", "On with UEFI lock on Secure Boot/UEFI (RunAsPPL=1)")], "enabled": True}
        elif val == 2:
            return {"status": "Protected (without UEFI lock)", "color": "green",
                    "details": [("LSASS Protection", "On without UEFI lock (RunAsPPL=2)")], "enabled": True}
        elif val == 0:
            return {"status": "Not Protected", "color": "red",
                    "details": [("LSASS Protection", "Off (RunAsPPL=0)")], "enabled": False}
        return {"status": "Not Configured", "color": "amber",
                "details": [("LSASS Protection", "Not set")]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_tamper_protection() -> Dict[str, Any]:
    try:
        c = _sr._wmi_namespace(r"root\Microsoft\Windows\Defender")
        status_obj = c.MSFT_MpComputerStatus()[0]
        try:
            tamper = bool(status_obj.IsTamperProtected)
        except Exception as exc:
            logger.warning("%s: check failed", "check_tamper_protection", exc_info=True)
            return {"status": "Unknown (pre-1903?)", "color": "amber", "available": False, "details": [("Tamper Protection", f"Not supported on this build? ({exc})")]}
        if tamper:
            return {"status": "On", "color": "green",
                    "details": [("Tamper Protection", "On")], "enabled": True}
        return {"status": "Off", "color": "red",
                "details": [("Tamper Protection", "Off")], "enabled": False}
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_pua_protection() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("PUA Protection", f"Could not read: {reason}")]}
        level = prefs.get("PUAProtection", 0)
        # Disabled=0, Enabled=1, AuditMode=2 -- read off the live cmdlet's own
        # enum, not from memory. This table had 1 and 2 the other way round and
        # coloured 2 green, so a machine that was only AUDITING potentially
        # unwanted applications was told it was blocking them.
        labels = {0: "Off", 1: "On (Block)", 2: "Audit Mode"}
        label = labels.get(level, f"Unknown ({level})")
        enabled = level == 1
        return {
            "status": label,
            "color": "green" if level == 1 else ("amber" if level == 2 else "red"),
            "available": True, "details": [("PUA Protection", label)],
            "enabled": enabled, "level": level,
        }
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_controlled_folder_access() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Controlled Folder Access", f"Could not read: {reason}")]}
        cfa = prefs.get("EnableControlledFolderAccess", 0)
        enabled = cfa == 1
        return {
            "status": "On" if enabled else "Off",
            "color": "green" if enabled else "red",
            "available": True,
            "details": [("Controlled Folder Access", "On" if enabled else "Off")],
            "enabled": enabled,
        }
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_cloud_protection() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Cloud Protection", f"Could not read: {reason}")]}
        maps = prefs.get("MAPSReporting", 0)
        samples = prefs.get("SubmitSamplesConsent", 0)
        maps_labels = {0: "Off", 1: "Basic", 2: "Advanced"}
        map_label = maps_labels.get(maps, str(maps))
        samp_labels = {0: "Never", 1: "Always prompt", 2: "Auto (safe)", 3: "Auto (all)"}
        samp_label = samp_labels.get(samples, str(samples))
        cloud_on = maps >= 1
        return {
            "status": map_label,
            "color": "green" if maps >= 2 else ("amber" if maps == 1 else "red"),
            "available": True,
            "details": [
                ("Cloud Protection", map_label),
                ("Sample Submission", samp_label),
            ],
            "enabled": cloud_on,
            "maps_level": maps,
            "samples_level": samples,
        }
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_defender_signatures() -> Dict[str, Any]:
    try:
        status = snapshots.mp_computer_status()
        reason = snapshots.unavailable("mp_computer_status")
        if reason is not None:
            return {"status": "Unavailable", "color": "amber", "available": False,
                    "details": [("Signatures", f"Could not retrieve: {reason}")]}
        data = status
        enabled = data.get("AntivirusEnabled", False)
        age_hours = data.get("AntivirusSignatureAge", -1)
        last_updated = str(data.get("AntivirusSignatureLastUpdated", ""))
        version = str(data.get("AntivirusSignatureVersion", "Unknown"))

        if age_hours >= 0:
            if age_hours < 24:
                age_color = "green"
                age_label = "Up to date"
            elif age_hours < 168:
                age_color = "amber"
                age_label = "Outdated"
            else:
                age_color = "red"
                age_label = "Stale"
        else:
            age_color = "amber"
            age_label = "Unknown"

        # Format the ISO timestamp
        if last_updated:
            try:
                from datetime import datetime
                dt = datetime.strptime(last_updated[:19], "%Y-%m-%dT%H:%M:%S")
                last_updated = dt.strftime("%Y-%m-%d %H:%M")
            except Exception:
                import logging
                _log = logging.getLogger(__name__)
                _log.debug("Could not parse AV signature timestamp '%s'", last_updated, exc_info=True)

        details = [
            ("AV Enabled", "Yes" if enabled else "No"),
            ("Signature Version", version),
            ("Signature Age", f"{age_hours}h" if age_hours >= 0 else "N/A"),
            ("Last Updated", last_updated or "N/A"),
        ]
        return {
            "status": age_label,
            "color": age_color,
            "available": True,
            "details": details,
            "age_hours": age_hours,
            "version": version,
            "last_updated": last_updated,
        }
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def check_rdp() -> Dict[str, Any]:
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"
    try:
        val = _sr._reg_read(key, "fDenyTSConnections")
        if val == 1:
            return {"status": "Disabled", "color": "green",
                    "details": [("RDP", "Off (deny connections)")], "enabled": False}
        elif val == 0:
            return {"status": "Enabled", "color": "red",
                    "details": [("RDP", "On (allow connections)")], "enabled": True}
        return {"status": "Not Configured", "color": "amber", "details": [("RDP", "Unknown")]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}


def _feature_list_in_hand() -> bool:
    """Is the optional_features snapshot both BUILT and usable?

    A refusal is cached like any other answer, so `name in _cache` alone says
    "somebody asked", not "somebody got a list". Unelevated that is exactly
    what happens -- the prefetch asks, DISM refuses, the empty result is
    cached -- and reading it as "the list is in hand" sent both cheap readers
    back to an unusable snapshot, which is how Firewall & Network's unreadable
    count went UP after the cheap sources were added.
    """
    return ("optional_features" in snapshots._cache
            and snapshots.unavailable("optional_features") is None)


def _smbv1_from_server_config() -> Optional[Dict[str, Any]]:
    """SMBv1's state without enumerating every optional feature on the box.

    `Get-WindowsOptionalFeature -Online` is a DISM enumeration: 7.9s of the
    8.8s Firewall & Network cost elevated, to read one control. This asks the
    SMB server what it is doing instead -- 1.02s, measured, and it answers an
    ordinary user, where the feature list needs elevation even to refuse.

    Returns None when it could not get an answer, which is never the same as
    "SMBv1 is off": "Disabled" is precisely the answer that would let somebody
    stop worrying about EternalBlue.
    """
    rc, out, err = _sr._ps(
        "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol "
        "| ConvertTo-Json -Compress", timeout=20)
    if rc != 0 or not out:
        logger.debug("SMB server config unavailable (rc=%s): %s", rc, err)
        return None
    try:
        data = json.loads(out)
    except ValueError:
        # rc 0 and unparseable: a cmdlet talking to the human as well as the
        # pipeline. Get-SpeculationControlSettings does exactly this.
        logger.debug("SMB server config did not parse: %r", out[:120])
        return None
    if isinstance(data, list):
        data = data[0] if data else {}
    enabled = data.get("EnableSMB1Protocol")
    if enabled is None:
        return None
    if enabled:
        return {"status": "Enabled", "color": "red", "available": True,
                "details": [("SMBv1", "On (vulnerable to EternalBlue)"),
                            ("Read from", "Get-SmbServerConfiguration")],
                "enabled": True}
    return {"status": "Disabled", "color": "green", "available": True,
            "details": [("SMBv1", "Off"),
                        ("Read from", "Get-SmbServerConfiguration")],
            "enabled": False}


def check_smbv1() -> Dict[str, Any]:
    try:
        # The feature list is the better answer -- it knows about the client
        # half too -- but only worth having if somebody has already paid for
        # it. Asking for it here is what BUILDS it.
        if not _sr._feature_list_in_hand():
            cheap = _sr._smbv1_from_server_config()
            if cheap is not None:
                return cheap

        features = snapshots.optional_features()
        reason = snapshots.unavailable("optional_features")
        if reason is not None:
            # This used to answer "Probably Disabled (Win10+)", green, with
            # available=True -- a guess dressed as a reading, and on this
            # machine it fires every unelevated run because
            # Get-WindowsOptionalFeature requires elevation. "Probably" is
            # not a state of the machine.
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("SMBv1", f"Could not read: {reason}")]}
        state = features.get("smb1protocol")
        if isinstance(state, str) and "Enabled" in state:
            return {"status": "Enabled", "color": "red", "available": True,
                    "details": [("SMBv1", "On (vulnerable to EternalBlue)")], "enabled": True}
        return {"status": "Disabled", "color": "green", "available": True,
                "details": [("SMBv1", "Off")], "enabled": False}
    except Exception as e:
        # A reader that threw took no reading. Without `available: False` this
        # is the shape that published a refused BitLocker read as "not
        # encrypted".
        return {"status": f"Error: {e}", "color": "amber",
                "available": False, "details": []}


def check_network_protection_defender() -> Dict[str, Any]:
    try:
        prefs = snapshots.mp_preference()
        reason = snapshots.unavailable("mp_preference")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Network Protection", f"Could not read: {reason}")]}
        np_val = prefs.get("EnableNetworkProtection", 0)
        labels = {0: "Off", 1: "On (Block)", 2: "Audit Mode"}
        label = labels.get(np_val, f"Unknown ({np_val})")
        enabled = np_val >= 1
        return {
            "status": label,
            "color": "green" if np_val == 1 else ("amber" if np_val == 2 else "red"),
            "available": True,
            "details": [("Network Protection", label)],
            "enabled": enabled,
            "level": np_val,
        }
    except Exception as e:
        return {"status": f"Error: {e}", "color": "amber", "details": []}
