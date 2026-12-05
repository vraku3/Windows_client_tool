"""
Security status data-gathering and action functions.

Check functions return a dict with: status (str), color ("green"|"amber"|"red"),
details (list of (key, value) tuples), and optionally enabled (bool).
Toggle functions return a dict with: success (bool), message (str), and
optionally before_value and after_value for revert tracking.
"""
from core.system_paths import powershell_exe

import json
import logging
import os
import subprocess
import sys
import winreg
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

from core.admin_utils import is_admin  # noqa: E402

CREATION_FLAGS = 0x08000000  # CREATE_NO_WINDOW


class _RefusalWeAlreadyKnew(Exception):
    """Raised instead of spending five seconds to be told what we know.

    A process cannot gain elevation while it runs, so an unelevated process
    asking a namespace that only answers administrators has a certain answer
    before it asks.
    """


#: Namespaces measured at a FIXED ~5s to refuse an ordinary user (2026-08-24,
#: three attempts each; 2026-08-29, again, per tab open). Only these two --
#: `root\Microsoft\Windows\Defender` answers unelevated and is not in here.
_ELEVATION_ONLY_NAMESPACES = frozenset({
    r"root\cimv2\Security\MicrosoftVolumeEncryption",
    r"root\cimv2\Security\MicrosoftTpm",
})


# ── Helpers ────────────────────────────────────────────────────────────────

def _ps(cmd: str, timeout: int = 30) -> Tuple[int, str, str]:
    """Run a PowerShell command and return (returncode, stdout, stderr)."""
    result = subprocess.run(
        [powershell_exe(), "-NoProfile", "-Command", cmd],
        capture_output=True, text=True, timeout=timeout,
        creationflags=CREATION_FLAGS,
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()


# Imported here, after _ps is defined, so the circular import resolves either
# way round: snapshots.py does `from .security_reader import _ps`, and by the
# time either module needs the other's contents, both have finished loading.
from . import snapshots  # noqa: E402

NEEDS_ADMIN = "Requires administrator"

#: WBEM_E_ACCESS_DENIED, as a signed HRESULT — what every privileged WMI
#: namespace answers to an ordinary user.
_WBEM_E_ACCESS_DENIED = -2147217405


#: Namespaces that have already answered access-denied in this process, and
#: the exception they answered with. Elevation cannot change while a process
#: runs, so one refusal settles it for the session.
_denied_namespaces: Dict[str, Exception] = {}
_denied_lock = Lock()


def _wmi_namespace(namespace: str):
    """Connect to a WMI namespace, remembering a refusal rather than repaying it.

    Being told "no" by these security namespaces costs a FIXED ~5 seconds --
    measured six times unelevated on 2026-08-24, 5.00-5.02s every attempt, all
    of them failures. It is the denial that is expensive, not the connect. The
    Overview dialled two of them on every refresh, so ten of its 12.4 seconds
    went on being refused twice, and the 30-second auto-refresh did it again
    for as long as the tab stayed open.

    Only an access-denied answer is remembered. A transient failure -- an
    unavailable RPC server, a service still starting -- must be retried, so it
    is re-raised without being latched.
    """
    with _denied_lock:
        remembered = _denied_namespaces.get(namespace)
    if remembered is not None:
        raise remembered

    if namespace in _ELEVATION_ONLY_NAMESPACES and not is_admin():
        # The 5 seconds buys nothing: this namespace does not answer ordinary
        # users, and elevation cannot arrive mid-process. Opening Device &
        # Boot cost 16.79s against 1.9s elevated, almost all of it here.
        raise _RefusalWeAlreadyKnew(namespace)

    import wmi

    try:
        return wmi.WMI(namespace=namespace)
    except Exception as exc:
        denied = isinstance(exc, wmi.x_access_denied) or getattr(
            getattr(exc, "com_error", None), "hresult", None
        ) == _WBEM_E_ACCESS_DENIED
        if denied:
            with _denied_lock:
                _denied_namespaces[namespace] = exc
            logger.debug("%s refused; not asking again this session", namespace)
        raise


def _wmi_failure_reason(exc: Exception) -> str:
    """Say what a failed WMI query means, not what its COM tuple looks like.

    `str(x_wmi)` is `<x_wmi: Unexpected COM Error (-2147217405, 'OLE error
    0x80041003', None, None)>`, which tells a user nothing and reads as a
    crash. The wmi package has already classified it — access denied gets its
    own subclass — so the answer is there to be used rather than stringified.
    """
    if isinstance(exc, _RefusalWeAlreadyKnew):
        return NEEDS_ADMIN
    try:
        import wmi

        if isinstance(exc, wmi.x_access_denied):
            return NEEDS_ADMIN
    except ImportError:
        logger.debug("_wmi_failure_reason: giving up on this read", exc_info=True)
        pass
    com_error = getattr(exc, "com_error", None)
    if getattr(com_error, "hresult", None) == _WBEM_E_ACCESS_DENIED:
        return NEEDS_ADMIN
    return str(exc)


def _secure_boot_from_registry() -> Optional[bool]:
    """Read Secure Boot state without elevation.

    `Confirm-SecureBootUEFI` needs administrator rights, but the value it
    reports is mirrored under `SecureBoot\\State`, which any user can read.
    The key exists only on UEFI firmware, so its absence — and only its
    absence — is what legitimately means "BIOS/Legacy".

    Returns True/False for enabled/disabled, or None when there is no key.
    """
    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        ) as key:
            return bool(winreg.QueryValueEx(key, "UEFISecureBootEnabled")[0])
    except OSError:
        return None


_HIVES = {
    "HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER,
    "HKCR": winreg.HKEY_CLASSES_ROOT, "HKU": winreg.HKEY_USERS,
    "HKCC": winreg.HKEY_CURRENT_CONFIG,
}


class RegistryReadError(OSError):
    """The value could not be read; this is not an absent value."""


def _registry_unavailable(exc: RegistryReadError) -> Dict[str, Any]:
    logger.warning("Security registry read failed: %s", exc)
    return {"status": "Unknown", "color": "amber", "available": False,
            "details": [("Registry", f"Could not read: {exc}")]}


def _reg_read(key: str, value: str, kind: str = "REG_DWORD") -> Optional[Any]:
    """Read a registry value. Returns None only if key or value is absent.

    Other OS errors raise RegistryReadError so readers cannot infer defaults.

    Was `reg query` in a subprocess at 21.1 ms a call, measured; winreg reads
    the same value in 0.015 ms. With ~150 controls to read that is the
    difference between a responsive pane and the Overview defect again.
    """
    hive_name, _, sub = key.partition("\\")
    hive = _HIVES.get(hive_name.upper())
    if hive is None:
        return None
    try:
        with winreg.OpenKey(hive, sub) as handle:
            raw, _ = winreg.QueryValueEx(handle, value)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RegistryReadError(f"{key} [{value}]: {exc}") from exc
    if kind == "REG_DWORD" and isinstance(raw, str):
        try:
            return int(raw, 16) if raw.startswith("0x") else int(raw)
        except ValueError:
            return raw
    return raw


def _reg_enum_subkeys(key: str) -> List[str]:
    """Enumerate subkey names under a registry key.

    Returns empty list if key does not exist. Raises RegistryReadError on access denial.
    """
    hive_name, _, sub = key.partition("\\")
    hive = _HIVES.get(hive_name.upper())
    if hive is None:
        return []
    try:
        with winreg.OpenKey(hive, sub) as handle:
            count = winreg.QueryInfoKey(handle)[0]
            return [winreg.EnumKey(handle, i) for i in range(count)]
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise RegistryReadError(f"{key}: {exc}") from exc


def _reg_write(key: str, value: str, data: Any, kind: str = "REG_DWORD") -> bool:
    """Write a registry value via reg add. Returns True on success."""
    try:
        cmd = ["reg", "add", key, "/v", value, "/t", kind, "/d", str(data), "/f"]
        result = subprocess.run(
            cmd,
            capture_output=True, text=True, timeout=10,
            creationflags=CREATION_FLAGS,
        )
        return result.returncode == 0
    except Exception:
        logger.warning("_reg_write: falling back after an error", exc_info=True)
        return False


def _resolve_mpcmdrun() -> str:
    """Resolve MpCmdRun.exe path using environment variables."""
    prog = os.environ.get("ProgramFiles", r"C:\Program Files")
    return os.path.join(prog, "Windows Defender", "MpCmdRun.exe")


def _cmd_run(cmd: List[str], timeout: int = 120) -> Tuple[int, str, str]:
    """Run an arbitrary command and return (returncode, stdout, stderr)."""
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        creationflags=CREATION_FLAGS,
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()


# ── Aggregation ────────────────────────────────────────────────────────────

def get_all_security_status() -> dict:
    return {
        "defender": check_defender(),
        "firewall": check_firewall(),
        "bitlocker": check_bitlocker(),
        "secure_boot_tpm": check_secure_boot_tpm(),
    }


def check_applocker() -> Dict[str, Any]:
    """Check if AppLocker (AppIDSvc) is configured via policy."""
    try:
        key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2"
        for sub in ["Exe", "Dll", "Msi", "Script"]:
            val = _reg_read(f"{key}\\{sub}", "EnforcementMode")
            if val is not None:
                mode_map = {0: "Audit Only", 1: "Enforce Rules"}
                mode = mode_map.get(val, f"Unknown ({val})")
                return {"status": f"Active ({mode})", "color": "green",
                        "details": [("AppLocker", f"Configured — {mode}")], "enabled": True}
        # Also check if just the service is running
        info = snapshots.service_states().get("appidsvc")
        if info and info.get("status") == "Running":
            return {"status": "Service Running", "color": "amber",
                    "details": [("AppLocker", "Service running, no rules detected")]}
        return {"status": "Not Configured", "color": "amber",
                "details": [("AppLocker", "Not configured")], "enabled": False}
    except RegistryReadError as exc:
        return _registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_applocker", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("AppLocker", f"Check failed: {exc}")]}


def check_windows_hello() -> Dict[str, Any]:
    """Check if Windows Hello for Business is configured."""
    try:
        key = r"HKLM\SOFTWARE\Policies\Microsoft\PassportForWork"
        val = _reg_read(key, "Enabled")
        if val == 1:
            return {"status": "Enabled", "color": "green",
                    "details": [("Windows Hello", "Configured via policy")], "enabled": True}
        # Check local machine config
        key2 = r"HKLM\SOFTWARE\Microsoft\Policies\PassportForWork"
        val2 = _reg_read(key2, "Enabled")
        if val2 == 1:
            return {"status": "Enabled", "color": "green",
                    "details": [("Windows Hello", "Policy enabled")], "enabled": True}
        # Check NGC key existence (indicates PIN/Hello configured for at least one user)
        rc, out, _ = _ps(
            "Get-ChildItem -Path 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\Ngc\\*' "
            "-ErrorAction SilentlyContinue | Measure-Object | Select-Object -ExpandProperty Count",
            timeout=15
        )
        if rc == 0 and out.strip() and int(out.strip()) > 0:
            return {"status": "Configured (users enrolled)", "color": "green",
                    "details": [("Windows Hello", f"{out.strip()} user(s) enrolled")],
                    "enabled": True}
        return {"status": "Not Configured", "color": "amber",
                "details": [("Windows Hello", "Not set up")], "enabled": False}
    except RegistryReadError as exc:
        return _registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_windows_hello", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("Windows Hello", f"Check failed: {exc}")]}


def get_overview_status() -> dict:
    """Just the fourteen cards the Overview tab draws.

    The pane used to call `get_extended_status()` and read fourteen of its
    seventy-eight keys. Measured unelevated on 2026-08-24: 37.3s for the full
    sweep against 12.4s for these fourteen -- and the module's own auto-refresh
    interval is 30 SECONDS, so the timer kept relaunching a sweep that had not
    finished. What the user saw was a pane stuck on "Loading...".
    """
    return {
        "defender": check_defender(),
        "firewall": check_firewall(),
        "bitlocker": check_bitlocker(),
        "secure_boot_tpm": check_secure_boot_tpm(),
        "uac": check_uac(),
        "smartscreen": check_smartscreen(),
        "hvci": check_hvci(),
        "credential_guard": check_credential_guard(),
        "lsass_protection": check_lsass_protection(),
        "tamper_protection": check_tamper_protection(),
        "rdp": check_rdp(),
        "smbv1": check_smbv1(),
        "applocker": check_applocker(),
        "windows_hello": check_windows_hello(),
    }


def get_extended_status() -> dict:
    """Full security posture: all checks in one call.

    Nothing in the app calls this on a paint path any more -- see
    `get_overview_status`. It stays whole as the full-report entry point.
    """
    return {
        **get_overview_status(),
        "pua_protection": check_pua_protection(),
        "controlled_folder_access": check_controlled_folder_access(),
        "cloud_protection": check_cloud_protection(),
        "network_protection": check_network_protection_defender(),
        # --- Defender Detail ---
        "def_behavior": check_defender_behavior_monitoring(),
        "def_nis": check_defender_nis(),
        "def_script_scan": check_defender_script_scanning(),
        "def_ioav": check_defender_ioav(),
        "def_email_scan": check_defender_email_scanning(),
        "def_archive_scan": check_defender_archive_scanning(),
        "def_removable_scan": check_defender_removable_drive(),
        "def_cloud_timeout": check_defender_cloud_timeout(),
        "def_cloud_block": check_defender_cloud_block_level(),
        "def_cpu_limit": check_defender_cpu_usage(),
        "def_check_sigs": check_defender_check_signatures(),
        "def_catchup_scan": check_defender_catchup_scan(),
        "def_threats": check_defender_threats(),
        "def_quarantine": check_defender_quarantine(),
        "def_last_scan": check_defender_last_scan(),
        "def_engine_ver": check_defender_engine_version(),
        "def_av_mode": check_defender_av_mode(),
        "def_oobe": check_defender_oobe(),
        "def_asr_rules": check_defender_asr_rules(),
        "def_elam": check_elam(),
        "def_scan_history": check_defender_scanning_history(),
        # --- Network ---
        "llmnr": check_llmnr(),
        "netbios": check_netbios_tcpip(),
        "wpad": check_wpad(),
        "mdns": check_mdns(),
        "winrm": check_winrm(),
        "remote_registry": check_remote_registry(),
        "telnet": check_telnet(),
        "smb_signing": check_smb_signing(),
        "ntlm_level": check_ntlm_level(),
        "network_profile": check_network_profile(),
        "fw_stealth": check_firewall_stealth(),
        "listening_ports": check_listening_ports(),
        "rdp_nla": check_rdp_nla(),
        "anonymous_restrict": check_anonymous_restrict(),
        "admin_shares": check_admin_shares(),
        "autorun": check_autorun(),
        # --- System Hardening ---
        "powershell_v2": check_powershell_v2(),
        "ps_constrained": check_ps_constrained_lang(),
        "ps_exec_policy": check_ps_execution_policy(),
        "ps_script_log": check_ps_script_block_logging(),
        "ps_transcription": check_ps_transcription(),
        "wdigest": check_wdigest(),
        "cached_logons": check_cached_logons(),
        "account_lockout": check_account_lockout(),
        "password_min_len": check_password_min_length(),
        "pagefile_clear": check_pagefile_clear(),
        "ctrl_alt_del": check_ctrl_alt_del(),
        # --- Features ---
        "sandbox": check_sandbox(),
        "hyperv": check_hyperv(),
        "wsl": check_wsl(),
        "audit_policy": check_audit_policy(),
        "tpm_details": check_tpm_details(),
        "bios_mode": check_bios_mode(),
        "test_signing": check_test_signing(),
        "windows_version": check_windows_version(),
        "wu_service": check_wu_service(),
        "wu_auto_update": check_wu_auto_update(),
        "dump_encryption": check_dump_encryption(),
        "bitlocker_enc": check_bitlocker_encryption(),
    }


def _windows_build() -> Optional[int]:
    try:
        return int(sys.getwindowsversion().build)
    except Exception:
        logger.warning("_windows_build: falling back after an error", exc_info=True)
        return None


def _file_present(path: str) -> Optional[bool]:
    """True, False, or None when the answer itself was refused.

    `os.path.exists` returns False for a file it is not allowed to stat, so
    "not found" and "not allowed to look" arrive identically -- which is how
    the SAM hive check reported a clean bill of health unelevated.
    """
    try:
        os.stat(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return None


# ── Re-exports ─────────────────────────────────────────────────────────────
#
# The readers live in `readers/`, one module per area. Every name they define
# is bound here as well, so `security_reader.check_x` and the tests that patch
# names on this module keep working. Order matters: a module may refer to
# names an EARLIER one defined (through `_sr`, at call time or import time).

from .readers.status_core import (  # noqa: E402,F401
    check_defender,
    check_firewall,
    check_bitlocker,
    check_secure_boot_tpm,
    check_uac,
    check_smartscreen,
    check_hvci,
    is_credential_guard_licensed,
    check_credential_guard,
    check_lsass_protection,
    check_tamper_protection,
    check_pua_protection,
    check_controlled_folder_access,
    check_cloud_protection,
    check_defender_signatures,
    check_rdp,
    _feature_list_in_hand,
    _smbv1_from_server_config,
    check_smbv1,
    check_network_protection_defender,
)
from .readers.actions_core import (  # noqa: E402,F401
    _set_mp_pref,
    get_defender_realtime,
    set_defender_realtime,
    set_defender_cloud,
    set_defender_sample_submission,
    set_pua_protection,
    set_controlled_folder_access,
    set_network_protection_defender,
    set_tamper_protection,
    set_firewall_profile,
    set_smartscreen,
    set_lsass_protection,
    set_uac_level,
    run_quick_scan,
    run_update_definitions,
    SecurityLogUnreadable,
    get_security_events,
)
from .readers.defender import (  # noqa: E402,F401
    _mp_pref_flag_check,
    check_defender_behavior_monitoring,
    check_defender_nis,
    check_defender_script_scanning,
    check_defender_ioav,
    check_defender_email_scanning,
    check_defender_archive_scanning,
    check_defender_removable_drive,
    check_defender_cloud_timeout,
    check_defender_cloud_block_level,
    check_defender_cpu_usage,
    check_defender_check_signatures,
    check_defender_catchup_scan,
    check_defender_threats,
    check_defender_quarantine,
    check_defender_last_scan,
    check_defender_engine_version,
    check_defender_av_mode,
    check_defender_oobe,
    check_defender_asr_rules,
    check_elam,
    check_defender_scanning_history,
)
from .readers.network import (  # noqa: E402,F401
    check_llmnr,
    check_netbios_tcpip,
    _WPAD_AUTODETECT_BIT,
    check_wpad,
    check_mdns,
    check_winrm,
    check_remote_registry,
    _telnet_from_disk,
    check_telnet,
    check_smb_signing,
    check_smb_server_signing,
    check_smb_guest_auth,
    check_ntlm_level,
    check_network_profile,
    _FIREWALL_ACTIONS,
    _firewall_action,
    _firewall_default_hint,
    check_firewall_stealth,
    check_firewall_outbound,
    _FIREWALL_LOGGING_KEYS,
    check_firewall_logging,
    check_listening_ports,
    check_rdp_nla,
    check_anonymous_restrict,
    check_admin_shares,
    check_autorun,
)
from .readers.hardening import (  # noqa: E402,F401
    check_usb_storage,
    check_powershell_v2,
    check_ps_constrained_lang,
    check_ps_execution_policy,
    check_ps_script_block_logging,
    check_ps_transcription,
    check_wdigest,
    check_cached_logons,
    check_account_lockout,
    check_password_min_length,
    check_pagefile_clear,
    check_ctrl_alt_del,
    check_sandbox,
    check_hyperv,
    check_wsl,
    check_audit_policy,
    check_tpm_details,
    check_bios_mode,
    check_test_signing,
    check_windows_version,
    check_wu_service,
    check_wu_auto_update,
    check_dump_encryption,
    _BITLOCKER_VOLUME_STATUS,
    _BITLOCKER_METHODS,
    _bitlocker_label,
    check_bitlocker_encryption,
)
from .readers.actions_extended import (  # noqa: E402,F401
    _get_mp_pref_value,
    set_defender_behavior_monitoring,
    set_defender_script_scanning,
    set_defender_email_scanning,
    set_defender_archive_scanning,
    set_defender_ioav,
    set_defender_removable_drive_scanning,
    set_defender_catchup_scans,
    set_defender_cloud_block_level,
    set_llmnr,
    set_wpad,
    set_wdigest_credential_caching,
    set_ntlm_level,
    set_cached_logons,
    set_pagefile_clear,
    set_ps_script_block_logging,
)
from .readers.services_features import (  # noqa: E402,F401
    _check_service,
    check_service_lanman_workstation,
    check_service_lanman_server,
    check_service_xbox_game_save,
    check_service_xbox_accessory,
    check_service_diag_track,
    check_service_maps_broker,
    check_service_walletsvc,
    check_service_fdrespub,
    check_service_net_tcp_port_sharing,
    check_service_remote_access_connection,
    check_service_telephony,
    _set_service_startup,
    set_service_wsearch,
    set_service_sysmain,
    set_service_fax,
    set_service_xbox_live,
    set_service_diag_track,
    set_service_wpn,
    set_service_maps_broker,
    set_service_fdphost,
    set_service_webclient,
    set_service_remote_registry_disabled,
    _check_win_feature,
    check_feature_windows_media_player,
    check_feature_work_folders,
    check_feature_print_xps,
    check_feature_internet_explorer,
    check_feature_netfx3,
    check_feature_iis,
    check_feature_windows_fax_scan,
    check_feature_simple_tcpip,
    check_feature_legacy_components,
    check_feature_direct_play,
    check_disk_cleanup_state,
    check_system_restore_disks,
    check_hibernation,
    check_fast_startup,
    check_core_isolation_summary,
    check_memory_integrity_registry,
    check_vulnerable_driver_blocklist,
)
from .readers.exploit_protection import (  # noqa: E402,F401
    _MITIGATION_NOTSET,
    _MITIGATION_ON,
    _MITIGATION_OFF,
    _mitigation_state,
    _mitigation_census,
    check_exploit_protection_system,
    check_exploit_protection_cfg,
    check_exploit_protection_dep,
    check_exploit_protection_aslr,
)
from .readers.services import (  # noqa: E402,F401
    _SERVICE_STATUS_LABELS,
    _SERVICE_START_LABELS,
    _service_status_label,
    _service_start_label,
    _service_facts,
    _svc_check,
    _svc_toggle,
    check_service_print_spooler,
    check_service_dnscache,
    check_service_dhcp,
    check_service_wsearch,
    check_service_sysmain,
    check_service_fax,
    check_service_xbox_live,
    check_service_diagtrack,
    check_service_wpn,
    check_service_mapsbroker,
    check_service_fdphost,
    check_service_webclient,
    check_service_bthserv,
    check_service_snmp,
    check_service_upnp,
    check_service_defender_status,
    set_remote_desktop,
    set_network_discovery,
    set_file_sharing,
)
from .readers.accounts import (  # noqa: E402,F401
    check_guest_account,
    check_autologon,
    check_last_username_hidden,
    check_screensaver_secure,
    check_screensaver_active,
    check_dns_servers,
    check_ntp_sync,
    set_screensaver_secure,
    set_last_username_hidden,
    _event_log_size,
    check_security_log_size,
    check_system_log_size,
)
from .readers.defender_policy import (  # noqa: E402,F401
    _EXCLUSION_REDACTED,
    _EXCLUSION_FIELDS,
    _EXCLUSION_LIST_CAP,
    _exclusion_items,
    _exclusion_count,
    _exclusion_entries_text,
    check_defender_exclusions,
    _THREAT_ACTION_LABELS,
    _THREAT_ACTION_UNPROTECTED,
    _threat_label,
    _threat_check,
    check_defender_threat_low,
    check_defender_threat_moderate,
    check_defender_threat_high,
    check_defender_threat_severe,
    _toggle_threat,
    set_defender_threat_low,
    set_defender_threat_moderate,
    set_defender_threat_high,
    set_defender_threat_severe,
    set_defender_scan_only_idle,
    set_defender_restore_point,
    set_defender_intrusion_prevention,
)
from .readers.cve import (  # noqa: E402,F401
    _speculation_fallback_details,
    _speculation_status,
    _speculation_read,
    check_spectre_v2,
    check_meltdown,
    check_l1tf,
    check_mds,
    check_ssbd,
    check_swapgs,
    check_tsx_async_abort,
    check_srbds,
    check_retbleed,
    check_mmio_stale_data,
    check_downfall_gds,
    check_zenbleed,
    check_inception,
    check_rfds,
    check_printnightmare,
    check_zerologon,
    check_petitpotam,
    check_follina,
    check_blacklotus,
    check_kerberos_armoring,
    check_credential_guard_vbs,
    _SMBGHOST_AFFECTED_BUILDS,
    check_smb_ghost,
    check_sam_hive_permissions,
    check_ntlm_relay_protection,
    _CVE_MITIGATION_CHECKS,
    check_windows_defender_cve_mitigations,
)
