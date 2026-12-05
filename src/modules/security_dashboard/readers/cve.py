"""CPU speculative-execution and named-CVE mitigation readers.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
from typing import Any, Dict, List, Optional, Tuple

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger
from ..security_reader import (  # noqa: F401
    RegistryReadError,
)


# ═══════════════════════════════════════════════════════════════════════════════
# CPU VULNERABILITY MITIGATIONS — Spectre, Meltdown, all known variants
#
# Backed by snapshots.speculation_control() -- ONE cached PowerShell call for
# all fourteen readers below (task-3b defect B), which uses
# Get-SpeculationControlSettings when already present and NEVER downloads or
# installs it (task-3b defect C1: a *read* must not fetch and execute code
# from the internet). When the module is absent the snapshot is a small
# registry-only dict that does not carry the per-CVE fields these readers
# look for -- `_speculation_read` treats a missing field as "could not
# determine" (status Unknown, amber) rather than letting `.get(key, False)`
# silently turn "we don't know" into "not mitigated" / red (defect C2, the
# project's canonical refused-read-reported-as-a-fact bug in its most
# alarming form: a failed module load must never read as "you are
# vulnerable").
# ═══════════════════════════════════════════════════════════════════════════════

def _speculation_fallback_details(d: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Informational detail lines surfacing the raw registry values behind
    the fallback, when the module is absent -- so an Unknown verdict still
    hands the user something real rather than a fetch nobody reads. This
    project deliberately does not decode these bits into a mitigated/
    vulnerable verdict (task-3b defect C1): that would risk a confident
    wrong answer, which is worse than a visibly missing one.
    """
    lines = []
    override = d.get("FeatureSettingsOverride")
    mask = d.get("FeatureSettingsOverrideMask")
    vbs = d.get("VirtualizationBasedSecurityEnabled")
    if override is not None:
        lines.append(("FeatureSettingsOverride",
                       hex(override) if isinstance(override, int) else str(override)))
    if mask is not None:
        lines.append(("FeatureSettingsOverrideMask",
                       hex(mask) if isinstance(mask, int) else str(mask)))
    if vbs is not None:
        lines.append(("Virtualization Based Security", "Enabled" if vbs else "Disabled"))
    return lines


def _speculation_status(raw) -> str:
    """Classify a SYSTEM_SPECULATION_CONTROL_*_STATUS string.

    Returns "immune", "mitigated", "disabled" or "unknown".

    DISABLED is tested BEFORE mitigated, and that is the whole point: the
    string SYSTEM_SPECULATION_CONTROL_SRSO_MITIGATION_DISABLED contains the
    substring "MITIGATION", so a naive `"MITIGATION" in status` classified an
    explicitly disabled mitigation as mitigated.
    """
    text = str(raw or "").upper()
    if not text:
        return "unknown"
    if "IMMUNE" in text or "NOT_AFFECTED" in text or "NOT_APPLICABLE" in text:
        return "immune"
    if "DISABLED" in text or "NOT_SUPPORTED" in text:
        return "disabled"
    if "MITIGATED" in text or "ENABLED" in text:
        return "mitigated"
    return "unknown"


def _speculation_read(cve_label: str, required_field: str):
    """(data, unavailable_response_or_None) for one CVE reader.

    `unavailable_response_or_None` is None when it is safe to read
    `required_field` from `data`. Otherwise it is the full Unknown/amber
    response the caller should return as-is -- either the snapshot fetch
    itself was refused (`snapshots.unavailable` had a reason), or it
    succeeded but is the registry-only fallback, which does not carry this
    field. Both are "could not determine", never a guessed verdict.
    """
    d = snapshots.speculation_control()
    reason = snapshots.unavailable("speculation_control")
    if reason is not None:
        return None, {"status": "Unknown", "color": "amber", "available": False,
                       "details": [(cve_label, f"Could not read: {reason}")]}
    if required_field not in d:
        return None, {"status": "Unknown", "color": "amber", "available": False,
                       "details": [(cve_label,
                                     "SpeculationControl module not present -- "
                                     "the registry fallback cannot determine this")]
                                  + _sr._speculation_fallback_details(d)}
    return d, None


def check_spectre_v2() -> Dict[str, Any]:
    """Spectre v2 / BTI (CVE-2017-5715)."""
    try:
        d, unavailable = _sr._speculation_read("Spectre v2", "BTIHardwarePresent")
        if unavailable is not None:
            return unavailable
        hw = d.get("BTIHardwarePresent", False)
        os_ok = d.get("BTIWindowsSupportEnabled", False) or d.get("BTIWindowsSupportPresent", False)
        retpoline = d.get("BTIKernelRetpolineEnabled", False)
        enabled = hw and os_ok
        status = "Mitigated" if enabled else ("Hardware OK but OS off" if hw else "Not mitigated")
        color = "green" if enabled else "red" if hw else "amber"
        return {"status": status, "color": color, "available": True,
                "details": [("BTI Hardware", "Present" if hw else "N/A"),
                            ("BTI OS Support", "Enabled" if os_ok else "Disabled"),
                            ("Retpoline", "Enabled" if retpoline else "N/A")], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_spectre_v2", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("Spectre v2", f"Check failed: {exc}")]}

def check_meltdown() -> Dict[str, Any]:
    """Meltdown (CVE-2017-5754)."""
    try:
        d, unavailable = _sr._speculation_read("Meltdown", "KVAShadowWindowsSupportPresent")
        if unavailable is not None:
            return unavailable
        hw_vuln = d.get("RdclHardwareProtectedReported") and not d.get("RdclHardwareProtected", True)
        kva_enabled = d.get("KVAShadowWindowsSupportEnabled", False)
        kva_required = d.get("KVAShadowRequired", False)
        if not hw_vuln and not kva_required:
            return {"status": "Not vulnerable (HW)", "color": "green", "available": True,
                    "details": [("Hardware", "Not vulnerable to Meltdown")], "enabled": True}
        status = "Mitigated (KPTI on)" if kva_enabled else ("Vulnerable (KPTI off)" if hw_vuln else "Unknown")
        color = "green" if kva_enabled or not hw_vuln else "red"
        return {"status": status, "color": color, "available": True,
                "details": [("Hardware Vulnerable", str(hw_vuln)), ("KVA Shadow", "On" if kva_enabled else "Off"),
                            ("KVA Required", str(kva_required))], "enabled": not hw_vuln or kva_enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_meltdown", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("Meltdown", f"Check failed: {exc}")]}

def check_l1tf() -> Dict[str, Any]:
    """L1TF/Foreshadow (CVE-2018-3615, -3620, -3646)."""
    try:
        d, unavailable = _sr._speculation_read("L1TF", "L1TFHardwareVulnerable")
        if unavailable is not None:
            return unavailable
        hw_vuln = d.get("L1TFHardwareVulnerable", True)
        os_present = d.get("L1TFWindowsSupportPresent", False)
        os_enabled = d.get("L1TFWindowsSupportEnabled", False)
        if not hw_vuln:
            return {"status": "Not vulnerable (HW)", "color": "green", "available": True,
                    "details": [("Hardware", "Not vulnerable to L1TF")], "enabled": True}
        enabled = os_present and os_enabled
        return {"status": "Mitigated" if enabled else "Vulnerable",
                "color": "green" if enabled else "red", "available": True,
                "details": [("OS Support", "Present" if os_present else "N/A"),
                            ("OS Enabled", "Yes" if os_enabled else "No")], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_l1tf", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("L1TF", f"Check failed: {exc}")]}

def check_mds() -> Dict[str, Any]:
    """MDS/Zombieload (CVE-2018-12126/127/130, CVE-2019-11091)."""
    try:
        d, unavailable = _sr._speculation_read("MDS", "MDSHardwareVulnerable")
        if unavailable is not None:
            return unavailable
        hw_vuln = d.get("MDSHardwareVulnerable", True)
        os_present = d.get("MDSWindowsSupportPresent", False)
        if not hw_vuln:
            return {"status": "Not vulnerable (HW)", "color": "green", "available": True,
                    "details": [("Hardware", "Not vulnerable to MDS")], "enabled": True}
        return {"status": "Mitigated" if os_present else "Vulnerable (no OS support)",
                "color": "green" if os_present else "red", "available": True,
                "details": [("OS MDS Support", "Present" if os_present else "Absent")], "enabled": os_present}
    except Exception as exc:
        logger.warning("%s: check failed", "check_mds", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("MDS", f"Check failed: {exc}")]}

def check_ssbd() -> Dict[str, Any]:
    """Spectre v4 / SSBD (CVE-2018-3639)."""
    try:
        d, unavailable = _sr._speculation_read("SSBD/Spectre v4", "SSBDHardwarePresent")
        if unavailable is not None:
            return unavailable
        hw_present = d.get("SSBDHardwarePresent", False)
        os_present = d.get("SSBDWindowsSupportPresent", False)
        sys_enabled = d.get("SSBDWindowsSupportEnabledSystemWide", False)
        enabled = hw_present and os_present and sys_enabled
        status = "System-wide enabled" if enabled else ("HW/OS present, not enabled" if hw_present else "N/A")
        color = "green" if enabled else "amber"
        return {"status": status, "color": color, "available": True,
                "details": [("HW Support", str(hw_present)), ("OS Support", str(os_present)),
                            ("System-Wide", "Yes" if sys_enabled else "No")], "enabled": enabled}
    except Exception as exc:
        logger.warning("%s: check failed", "check_ssbd", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("SSBD/Spectre v4", f"Check failed: {exc}")]}

def check_swapgs() -> Dict[str, Any]:
    """SWAPGS (CVE-2019-1125)."""
    try:
        d, unavailable = _sr._speculation_read("SWAPGS", "BhbEnabled")
        if unavailable is not None:
            return unavailable
        # `BhbEnabled or BhbDisabledSystemPolicy is False` used to be the test,
        # which reads "no policy turned it off" as "it is on" -- and that
        # second clause is True on any machine with no such policy, so this
        # rendered GREEN with BhbEnabled False. The mitigation's own flag is
        # the only thing that says it is running.
        enabled = bool(d.get("BhbEnabled", False))
        by_policy = bool(d.get("BhbDisabledSystemPolicy", False))
        no_hardware = bool(d.get("BhbDisabledNoHardwareSupport", False))
        if enabled:
            status, color = "Mitigated", "green"
        elif by_policy:
            status, color = "Disabled by policy", "red"
        elif no_hardware:
            status, color = "Not applicable (no hardware support)", "green"
        else:
            status, color = "Not enabled", "amber"
        return {"status": status, "color": color, "available": True,
                "details": [("BHB Mitigation", status),
                            ("BhbEnabled", str(enabled)),
                            ("Disabled by policy", str(by_policy))],
                "enabled": enabled}
    except Exception as exc:
        # "N/A" here (not "Unknown") used to be swept into the aggregate's
        # "mitigated" bucket by its "N/A" substring check -- an unexpected
        # exception told the user they were protected against SWAPGS.
        logger.warning("%s: check failed", "check_swapgs", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("SWAPGS", f"Check failed: {exc}")]}

def check_tsx_async_abort() -> Dict[str, Any]:
    """TSX Async Abort / TAA (CVE-2019-11135) — checked via MDS/SBDR/FBSDP."""
    try:
        d, unavailable = _sr._speculation_read("TAA", "SBDRSSDPHardwareVulnerable")
        if unavailable is not None:
            return unavailable
        ok = not d.get("SBDRSSDPHardwareVulnerable", True) and not d.get("FBSDPHardwareVulnerable", True)
        return {"status": "Mitigated (HW immune)" if ok else "Unknown", "color": "green" if ok else "amber",
                "available": True,
                "details": [("SBDR HW Vulnerable", str(d.get("SBDRSSDPHardwareVulnerable", "?"))),
                            ("FBSDP HW Vulnerable", str(d.get("FBSDPHardwareVulnerable", "?")))]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_tsx_async_abort", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("TAA", f"Check failed: {exc}")]}

def check_srbds() -> Dict[str, Any]:
    """SRBDS/CrossTalk (CVE-2020-0543) — checked via SBDR."""
    try:
        d, unavailable = _sr._speculation_read("SRBDS", "SBDRSSDPHardwareVulnerable")
        if unavailable is not None:
            return unavailable
        ok = not d.get("SBDRSSDPHardwareVulnerable", True)
        return {"status": "Not vulnerable (HW)" if ok else "Unknown", "color": "green" if ok else "amber",
                "available": True, "details": [("SBDR HW", "Immune" if ok else "Unknown")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_srbds", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("SRBDS", f"Check failed: {exc}")]}

def check_retbleed() -> Dict[str, Any]:
    """Retbleed (CVE-2022-29900/29901)."""
    try:
        d, unavailable = _sr._speculation_read("Retbleed", "BranchConfusionStatus")
        if unavailable is not None:
            return unavailable
        branch_ok = d.get("BranchConfusionStatus", "").upper() == "SYSTEM_SPECULATION_CONTROL_BRANCH_CONFUSION_HARDWARE_IMMUNE"
        retpoline = d.get("BTIKernelRetpolineEnabled", False)
        cured = branch_ok or retpoline
        return {"status": "Mitigated" if cured else "Unknown", "color": "green" if cured else "amber",
                "available": True,
                "details": [("Branch Confusion", "HW Immune" if branch_ok else "Unknown"),
                            ("Retpoline", "On" if retpoline else "Off")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_retbleed", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("Retbleed", f"Check failed: {exc}")]}

def check_mmio_stale_data() -> Dict[str, Any]:
    """MMIO Stale Data (CVE-2022-21123/125/127/166) — checked via FBClear."""
    try:
        d, unavailable = _sr._speculation_read("MMIO", "FBClearWindowsSupportPresent")
        if unavailable is not None:
            return unavailable
        # Support being PRESENT is the mitigation shipping, not the mitigation
        # running. This reported "Mitigated / green" off the present flag
        # alone, on a machine whose FBClearWindowsSupportEnabled is False.
        present = bool(d.get("FBClearWindowsSupportPresent", False))
        enabled = bool(d.get("FBClearWindowsSupportEnabled", False))
        vulnerable_fields = ("SBDRSSDPHardwareVulnerable",
                             "FBSDPHardwareVulnerable",
                             "PSDPHardwareVulnerable")
        reported = [f for f in vulnerable_fields if f in d]
        hw_vulnerable = [f for f in reported if d.get(f)]
        details = [("Fill Buffer Clear support",
                    "Present" if present else "Absent"),
                   ("Fill Buffer Clear enabled", "Yes" if enabled else "No")]
        details += [(f, str(d.get(f))) for f in reported]
        if reported and not hw_vulnerable:
            return {"status": "Not vulnerable (hardware)", "color": "green",
                    "available": True, "details": details, "enabled": True}
        if enabled:
            return {"status": "Mitigated", "color": "green", "available": True,
                    "details": details, "enabled": True}
        return {"status": "Not enabled" if present else "No OS support",
                "color": "amber", "available": True,
                "details": details, "enabled": False}
    except Exception as exc:
        # Same reasoning as check_swapgs's except-branch above: "N/A" read
        # as "mitigated" to the aggregate's classifier, so an exception here
        # told the user they were protected against MMIO Stale Data.
        logger.warning("%s: check failed", "check_mmio_stale_data", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("MMIO", f"Check failed: {exc}")]}

def check_downfall_gds() -> Dict[str, Any]:
    """Downfall / GDS (CVE-2022-40982)."""
    try:
        d, unavailable = _sr._speculation_read("Downfall", "GdsStatus")
        if unavailable is not None:
            return unavailable
        status = d.get("GdsStatus", "")
        immune = "HARDWARE_IMMUNE" in str(status).upper()
        return {"status": "Not vulnerable (HW immune)" if immune else status,
                "color": "green" if immune else "amber", "available": True,
                "details": [("GDS Status", str(status))]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_downfall_gds", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("Downfall", f"Check failed: {exc}")]}

def check_zenbleed() -> Dict[str, Any]:
    """Zenbleed (CVE-2023-20593) — AMD Zen 2."""
    try:
        d, unavailable = _sr._speculation_read("Zenbleed", "DivideByZeroStatus")
        if unavailable is not None:
            return unavailable
        div_by_zero = str(d.get("DivideByZeroStatus", "")).upper()
        mitigated = "MITIGATED" in div_by_zero
        return {"status": "Mitigated" if mitigated else "Unknown",
                "color": "green" if mitigated else "amber", "available": True,
                "details": [("Divide by Zero", str(d.get("DivideByZeroStatus", "N/A")))]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_zenbleed", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("Zenbleed", f"Could not read: {exc}")]}

def check_inception() -> Dict[str, Any]:
    """Inception (CVE-2023-20569) — AMD Zen 3/4, checked via SRSO."""
    try:
        d, unavailable = _sr._speculation_read("Inception", "SrsoStatus")
        if unavailable is not None:
            return unavailable
        # `"MITIGATION" in srso` matched SRSO_MITIGATION_DISABLED, so a status
        # that says the mitigation is DISABLED rendered as Mitigated, green,
        # on an AMD machine -- and Inception is an AMD Zen 3/4 flaw.
        raw = d.get("SrsoStatus")
        labels = {"immune": ("Not vulnerable (hardware immune)", "green", True),
                  "mitigated": ("Mitigated", "green", True),
                  "disabled": ("Mitigation disabled", "red", False),
                  "unknown": (f"Unknown ({raw})", "amber", False)}
        status, color, ok = labels[_sr._speculation_status(raw)]
        return {"status": status, "color": color, "available": True,
                "details": [("SRSO Status", str(raw or "N/A"))], "enabled": ok}
    except Exception as exc:
        logger.warning("%s: check failed", "check_inception", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("Inception", f"Check failed: {exc}")]}

def check_rfds() -> Dict[str, Any]:
    """RFDS (CVE-2023-28746) — Register File Data Sampling (Atom)."""
    try:
        d, unavailable = _sr._speculation_read("RFDS", "RfdsStatus")
        if unavailable is not None:
            return unavailable
        status = str(d.get("RfdsStatus", "")).upper()
        immune = "IMMUNE" in status
        return {"status": "Not vulnerable (HW immune)" if immune else "Unknown",
                "color": "green" if immune else "amber", "available": True,
                "details": [("RFDS Status", str(d.get("RfdsStatus", "N/A")))]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_rfds", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("RFDS", f"Could not read: {exc}")]}


# ═══════════════════════════════════════════════════════════════════════════════
# TOP WINDOWS 11 CVE MITIGATION CHECKS (PrintNightmare, Zerologon, etc.)
# ═══════════════════════════════════════════════════════════════════════════════

def check_printnightmare() -> Dict[str, Any]:
    """PrintNightmare (CVE-2021-34527, CVE-2021-36958)."""
    try:
        key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
        restrict = _sr._reg_read(key, "RestrictDriverInstallationToAdministrators")
        no_warn = _sr._reg_read(key, "NoWarningNoElevationOnInstall")
        update_pr = _sr._reg_read(key, "UpdatePromptSettings")
        protected = restrict == 1
        details = [
            ("Restrict Drivers to Admins", "Yes" if protected else "No (vulnerable)"),
            ("No Warning on Install", "Disabled" if no_warn == 0 else "Enabled" if no_warn == 1 else "Not set"),
            ("Update Prompt", "On" if update_pr == 1 else "Off" if update_pr == 0 else "Not set"),
        ]
        return {"status": "Mitigated" if protected else "Not Mitigated",
                "color": "green" if protected else "red",
                "details": details, "enabled": protected}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)

def check_zerologon() -> Dict[str, Any]:
    """Zerologon (CVE-2020-1472) — Netlogon secure channel."""
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
        full_secure = _sr._reg_read(key, "FullSecureChannelProtection")
        seal_secure = _sr._reg_read(key, "SealSecureChannel")
        sign_secure = _sr._reg_read(key, "SignSecureChannel")
        protected = full_secure == 1
        details = [
            ("Full Secure Channel", "On" if full_secure == 1 else "Off" if full_secure == 0 else "Not set"),
            ("Seal Secure", "Yes" if seal_secure == 1 else "No" if seal_secure == 0 else "Not set"),
            ("Sign Secure", "Yes" if sign_secure == 1 else "No" if sign_secure == 0 else "Not set"),
        ]
        return {"status": "Mitigated" if protected else "Not Mitigated",
                "color": "green" if protected else "red",
                "details": details, "enabled": protected}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)

def check_petitpotam() -> Dict[str, Any]:
    """PetitPotam (CVE-2021-36942) — NTLM relay via EPA."""
    try:
        wk_key = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
        sv_key = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
        wk_epa = _sr._reg_read(wk_key, "RequireExtendedProtection")
        sv_epa = _sr._reg_read(sv_key, "RequireExtendedProtection")
        protected = (wk_epa == 1) or (sv_epa == 1)
        details = [
            ("Workstation EPA", "On" if wk_epa == 1 else "Off" if wk_epa == 0 else "Not set"),
            ("Server EPA", "On" if sv_epa == 1 else "Off" if sv_epa == 0 else "Not set"),
        ]
        return {"status": "Mitigated" if protected else "Not Mitigated",
                "color": "green" if protected else "red",
                "details": details, "enabled": protected}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)

def check_follina() -> Dict[str, Any]:
    """Follina (CVE-2022-30190) — MSDT URL protocol."""
    try:
        key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnosticsProvider\Policy"
        disabled = _sr._reg_read(key, "DisableQueryRemoteServer")
        protected = disabled == 1
        return {"status": "Protected" if protected else "Not Protected",
                "color": "green" if protected else "red",
                "details": [("MSDT Remote Query", "Disabled" if disabled == 1 else "Enabled" if disabled == 0 else "Not set")],
                "enabled": protected}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)

def check_blacklotus() -> Dict[str, Any]:
    """BlackLotus (CVE-2023-24932) — Secure Boot bypass."""
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot"
        updates = _sr._reg_read(key, "AvailableUpdates")
        applied = _sr._reg_read(key, "AppliedUpdates")
        details = [("Available Updates", f"0x{updates:X}" if updates else "None"),
                   ("Applied Updates", f"0x{applied:X}" if applied else "None")]
        ok = (updates is not None and applied is not None and applied >= updates) or (applied and applied > 0)
        return {"status": "Patched" if ok else "May need updates",
                "color": "green" if ok else "amber",
                "details": details, "enabled": ok}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)

def check_kerberos_armoring() -> Dict[str, Any]:
    """Kerberos PAC armoring (CVE-2022-33679, CVE-2022-33647)."""
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters"
        pac = _sr._reg_read(key, "KrbtgtFullPacSignature")
        details = [("Full PAC Signature", "On" if pac == 1 else "Off" if pac == 0 else "Not set")]
        return {"status": "ARMORED" if pac == 1 else "Not Armored",
                "color": "green" if pac == 1 else "amber",
                "details": details, "enabled": pac == 1}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)

def check_credential_guard_vbs() -> Dict[str, Any]:
    """VBS-based Credential Guard (CVE-2022-22047, CVE-2021-36934)."""
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard"
        vbs = _sr._reg_read(key, "EnableVirtualizationBasedSecurity")
        req = _sr._reg_read(key, "RequirePlatformSecurityFeatures")
        details = [("VBS Enabled", "Yes" if vbs == 1 else "No" if vbs == 0 else "Not configured"),
                   ("Platform Security", "Required" if req and req > 0 else "Not required")]
        return {"status": "VBS Active" if vbs == 1 else "VBS Off",
                "color": "green" if vbs == 1 else "red",
                "details": details, "enabled": vbs == 1}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)

#: Windows 10 1903 and 1909. No other build shipped SMBv3.1.1 compression.
_SMBGHOST_AFFECTED_BUILDS = (18362, 18363)


def check_smb_ghost() -> Dict[str, Any]:
    """SMBGhost (CVE-2020-0796) — SMBv3 compression RCE."""
    try:
        # This used to read the SMB1 value and report "SMBv1 Disabled (safe)".
        # SMBGhost is not about SMBv1 at all: it is the SMBv3.1.1 compression
        # RCE, its registry mitigation is DisableCompression, and only builds
        # 18362 and 18363 (1903/1909) ever shipped the vulnerable code. The
        # card was answering confidently about a different vulnerability.
        build = _sr._windows_build()
        if build is not None and build not in _SMBGHOST_AFFECTED_BUILDS:
            return {"status": f"Not affected (build {build})", "color": "green",
                    "available": True, "enabled": True,
                    "details": [("SMBv3.1.1 compression",
                                 "Only Windows 10 1903/1909 were affected")]}
        disabled = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Services"
                             r"\LanmanServer\Parameters", "DisableCompression")
        mitigated = disabled == 1
        return {"status": "Mitigated" if mitigated else "Not mitigated",
                "color": "green" if mitigated else "red",
                "available": True, "enabled": mitigated,
                "details": [("SMBv3 compression",
                             "Disabled" if mitigated else "Enabled"),
                            ("Windows build", str(build))]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_smb_ghost", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("SMBGhost", f"Check failed: {exc}")]}

def check_sam_hive_permissions() -> Dict[str, Any]:
    """HiveNightmare (CVE-2021-36934) — SAM file readable by non-admin (Win10/11 pre-July 2021)."""
    try:
        sam_path = r"C:\Windows\System32\config\SAM"
        # Both halves of this used to fall through to GREEN when they failed.
        # Unelevated, os.stat on the SAM hive raises PermissionError (winerror
        # 5) and os.path.exists flattens that to False -- "file not found",
        # scored as "not vulnerable". icacls then fails too (rc 1, "Failed
        # processing 1 files"), and an empty result matched no BUILTIN\Users
        # line, which also scored as safe.
        present = _sr._file_present(sam_path)
        if present is None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("SAM hive",
                                 "Cannot examine the file unelevated -- this "
                                 "is a refusal, not an absence")]}
        if present is False:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("SAM hive", f"{sam_path} not found")]}
        rc, out, err = _sr._ps(f"icacls '{sam_path}'", timeout=10)
        # EVERY successful icacls run ends with "Failed processing 0 files",
        # so testing for that substring rejected the success case as well --
        # found by running the probe elevated, where icacls works.
        failed = any(line.strip().startswith("Failed processing")
                     and not line.strip().startswith("Failed processing 0")
                     for part in (out or "").split(";")
                     for line in [part])
        if rc != 0 or not out or failed or "Access is denied" in (out or ""):
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("SAM ACL",
                                 f"icacls could not read the ACL: "
                                 f"{(out or err or '').strip()[:60]}")]}
        users_lines = [line for line in out.splitlines()
                       if "BUILTIN\\Users" in line]
        has_users_read = any(marker in line for line in users_lines
                             for marker in (":(R", ":(F)", ":(M)", "(RX)"))
        if not has_users_read:
            return {"status": "Restricted (safe)", "color": "green",
                    "available": True, "enabled": True,
                    "details": [("SAM ACL", "BUILTIN\\Users has no read access")]}
        return {"status": "Exposed (vulnerable)", "color": "red",
                "available": True, "enabled": False,
                "details": [("SAM ACL", "BUILTIN\\Users has read access!")]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_sam_hive_permissions", exc_info=True)
        return {"status": "Unknown", "color": "amber", "available": False, "details": [("HiveNightmare", f"Check failed: {exc}")]}

def check_ntlm_relay_protection() -> Dict[str, Any]:
    """NTLM relay attack mitigations (PetitPotam, DFSCoerce, etc.)."""
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"
        restrict_out = _sr._reg_read(key, "RestrictSendingNTLMTraffic")
        restrict_in = _sr._reg_read(key, "RestrictReceivingNTLMTraffic")
        details = [
            ("Outgoing NTLM Restricted", "Yes" if restrict_out == 2 else "Partial" if restrict_out == 1 else "No"),
            ("Incoming NTLM Restricted", "Yes" if restrict_in == 2 else "Partial" if restrict_in == 1 else "No"),
        ]
        ok = restrict_out == 2 and restrict_in == 2
        return {"status": "Hardened" if ok else "Not Hardened",
                "color": "green" if ok else "amber",
                "details": details, "enabled": ok}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)

#: id (the reader's own function name) -> (display label, reader function).
#: The id is what a caller's `readings` mapping keys on -- see
#: `check_windows_defender_cve_mitigations` below.
_CVE_MITIGATION_CHECKS = [
    ("check_spectre_v2", "Spectre v2", check_spectre_v2),
    ("check_meltdown", "Meltdown", check_meltdown),
    ("check_l1tf", "L1TF/Foreshadow", check_l1tf),
    ("check_mds", "MDS/Zombieload", check_mds),
    ("check_ssbd", "Spectre v4/SSBD", check_ssbd),
    ("check_printnightmare", "PrintNightmare", check_printnightmare),
    ("check_zerologon", "Zerologon", check_zerologon),
    ("check_petitpotam", "PetitPotam", check_petitpotam),
    ("check_follina", "Follina", check_follina),
    ("check_blacklotus", "BlackLotus", check_blacklotus),
    ("check_kerberos_armoring", "Kerberos Armoring", check_kerberos_armoring),
    ("check_credential_guard_vbs", "Credential Guard", check_credential_guard_vbs),
    ("check_smb_ghost", "SMB Ghost", check_smb_ghost),
    ("check_sam_hive_permissions", "HiveNightmare", check_sam_hive_permissions),
    ("check_ntlm_relay_protection", "NTLM Relay", check_ntlm_relay_protection),
    ("check_swapgs", "SWAPGS", check_swapgs),
    ("check_tsx_async_abort", "TSX Abort", check_tsx_async_abort),
    ("check_srbds", "SRBDS", check_srbds),
    ("check_retbleed", "Retbleed", check_retbleed),
    ("check_mmio_stale_data", "MMIO Stale", check_mmio_stale_data),
    ("check_downfall_gds", "Downfall/GDS", check_downfall_gds),
    ("check_zenbleed", "Zenbleed", check_zenbleed),
    ("check_inception", "Inception", check_inception),
    ("check_rfds", "RFDS", check_rfds),
]


def check_windows_defender_cve_mitigations(
        readings: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Aggregate check: all major Win10/11 CVEs.

    Pass `readings` -- a mapping of reader function name (e.g.
    "check_spectre_v2") to that reader's already-computed result dict -- to
    have this consume readings a caller already took instead of re-running
    them. Any of the 24 sub-checks not present in `readings` is still called
    directly here.

    Called with no arguments, as other code and tests may depend on being
    able to do, this re-runs all 24 sub-readers itself every time. That is
    the slow path (task-3b measured it at ~30s before the sub-readers were
    cached) -- prefer passing `readings` wherever the caller already has
    them, e.g. the CVE tab's own sweep.
    """
    readings = readings or {}
    mitigated, vulnerable, na = 0, 0, 0
    details = []
    for key, name, fn in _CVE_MITIGATION_CHECKS:
        try:
            r = readings[key] if key in readings else fn()
            s = r.get("status", "")
            if r.get("available") is False or s == "Unknown":
                na += 1
                details.append((name, f"Unknown: {s[:40]}" if s and s != "Unknown" else "Unknown"))
            elif "Mitigated" in s or "Protected" in s or "Patched" in s or "Hardened" in s or "Not vulnerable" in s or "ARMORED" in s or "VBS Active" in s or "N/A" in s or "Restricted" in s or "Disabled (safe)" in s:
                mitigated += 1
                details.append((name, s[:50]))
            else:
                vulnerable += 1
                details.append((name, f"CHECK: {s[:40]}"))
        except Exception:
            logger.warning("check_windows_defender_cve_mitigations: falling back after an error", exc_info=True)
            na += 1
            details.append((name, "Check failed"))
    if vulnerable > 0:
        color, overall = "red", f"{vulnerable} issue(s) need attention"
    elif na > 0:
        color, overall = "amber", f"{mitigated} OK, {na} unknown"
    else:
        color, overall = "green", f"All {mitigated} mitigations active"
    return {"status": overall, "color": color, "details": details[:15]}
