"""Network exposure readers: name resolution, remote access, SMB, NTLM, firewall, autorun.

Split out of security_reader.py (2026-12-05), which re-exports every name
defined here, so callers and tests keep using `security_reader.<name>`.
Every function call (helpers, sibling readers, even readers in this same
module) goes through `_sr` at call time, so a test that patches any
function on security_reader reaches the code that moved here.
"""
import json
import os
from typing import Any, Dict, Optional

from .. import security_reader as _sr
from .. import snapshots
from ..security_reader import logger
from ..security_reader import (  # noqa: F401
    RegistryReadError,
)


# ═══════════════════════════════════════════════════════════════════════════════
# CATEGORY B — NETWORK SECURITY (17 checks)
# ═══════════════════════════════════════════════════════════════════════════════

def check_llmnr() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast")
        if val is None:
            # No policy means LLMNR is ON: that is Windows' default,
            # and it is the state this control exists to change.
            return {"status": "Not Configured", "color": "amber",
                    "available": True, "enabled": True,
                    "details": [("LLMNR", "No policy — enabled by default")]}
        disabled = val == 0
        return {"status": "Disabled" if disabled else "Enabled",
                "available": True,
                "color": "green" if disabled else "red",
                "details": [("LLMNR", "Off" if disabled else "On (MitM risk)")],
                "enabled": not disabled}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_llmnr", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_netbios_tcpip() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters", "NodeType")
        if val is None:
            # No NodeType means H-node, which has NetBIOS ON.
            node_label = "No NodeType — default H-node"
            disabled = False
            status_text = "Not Configured"
        else:
            labels = {1: "B-node (broadcast)", 2: "P-node: no broadcast name resolution", 4: "M-node", 8: "H-node (default)"}
            node_label = labels.get(val, f"Unknown ({val})")
            disabled = val == 2
            status_text = node_label

        details = [("NetBIOS NodeType", node_label),
                   ("Scope", "P-node uses WINS; NetBIOS over TCP/IP remains controlled per adapter")]

        # Audit per-adapter NetbiosOptions
        try:
            ifaces = _sr._reg_enum_subkeys(r"HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces")
            if ifaces:
                disabled_count = 0
                for iface in ifaces:
                    opt = _sr._reg_read(rf"HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\{iface}", "NetbiosOptions")
                    if opt == 2:
                        disabled_count += 1
                total = len(ifaces)
                if disabled_count == total:
                    details.append(("Adapter NetBIOS", f"Disabled on all {total} interfaces (ports 137-139 closed)"))
                else:
                    active = total - disabled_count
                    details.append(("Adapter NetBIOS", f"Active on {active}/{total} interfaces ({disabled_count} disabled)"))
            else:
                details.append(("Adapter NetBIOS", "No interfaces configured"))
        except RegistryReadError as exc:
            logger.debug("Could not read NetBT interfaces: %s", exc)
            details.append(("Adapter NetBIOS", "Could not audit interface keys"))

        return {"status": status_text, "available": True, "node_type": val,
                "color": "green" if disabled else ("amber" if val in (8, None) else "red"),
                "details": details,
                "enabled": not disabled}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_netbios_tcpip", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

#: Bit 0x08 of DefaultConnectionSettings byte 8 is "Automatically detect
#: settings" -- the switch that makes this machine ask the network where its
#: proxy configuration is, which is what WPAD poisoning answers.
_WPAD_AUTODETECT_BIT = 0x08


def check_wpad() -> Dict[str, Any]:
    """WPAD auto-detect, per user and machine policy.

    The `AutoDetect` value this used to read is absent on a default Windows,
    and absence was reported as "Disabled (default)" in GREEN. It is not the
    setting: Internet Settings keeps auto-detect in bit 0x08 of byte 8 of
    DefaultConnectionSettings, and on this machine that bit is SET.
    """
    try:
        machine_disabled = _sr._reg_read(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp",
            "DisableWpad"
        )
        if machine_disabled == 1:
            return {"status": "Disabled (machine policy)", "color": "green", "available": True,
                    "details": [("WPAD Auto-Detect", "Disabled machine-wide via WinHttp policy")],
                    "enabled": False}

        val = _sr._reg_read(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings", "AutoDetect")
        if val is not None:
            enabled = val != 0
            return {"status": "Enabled" if enabled else "Disabled",
                    "color": "red" if enabled else "green", "available": True,
                    "details": [("WPAD Auto-Detect (AutoDetect value)",
                                 "On" if enabled else "Off")],
                    "enabled": enabled}
        raw = _sr._reg_read(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion"
                        r"\Internet Settings\Connections",
                        "DefaultConnectionSettings", "REG_BINARY")
        if not raw or len(raw) < 9:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("WPAD Auto-Detect",
                                 "Neither AutoDetect nor DefaultConnectionSettings "
                                 "could be read")]}
        enabled = bool(raw[8] & _WPAD_AUTODETECT_BIT)
        return {"status": "Enabled" if enabled else "Disabled",
                "color": "red" if enabled else "green", "available": True,
                "details": [("WPAD Auto-Detect",
                             "On (this machine asks the network for its proxy)"
                             if enabled else "Off"),
                            ("Connection flags", f"0x{raw[8]:02X}")],
                "enabled": enabled}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_wpad", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_mdns() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", "EnableMDNS")
        if val is None:
            # Windows enables mDNS by default.
            return {"status": "Not Configured", "color": "amber",
                    "available": True, "enabled": True,
                    "details": [("mDNS", "No policy — enabled by default")]}
        disabled = val == 0
        return {"status": "Disabled" if disabled else "Enabled",
                "available": True,
                "color": "green" if disabled else "red",
                "details": [("mDNS", "Off" if disabled else "On")],
                "enabled": not disabled}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_mdns", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_winrm() -> Dict[str, Any]:
    try:
        services = snapshots.service_states()
        reason = snapshots.unavailable("service_states")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("WinRM", f"Could not read: {reason}")]}
        info = services.get("winrm")
        if info is None:
            return {"status": "Not Installed", "color": "green", "available": True,
                    "details": [("WinRM", "Not found")], "enabled": False}
        status = str(info.get("status") or "")
        running = "Running" in status or status == "4"
        return {"status": "Running" if running else "Stopped",
                "color": "red" if running else "green", "available": True,
                "details": [("WinRM", "Running" if running else "Stopped")], "enabled": running}
    except Exception as exc:
        logger.warning("%s: check failed", "check_winrm", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_remote_registry() -> Dict[str, Any]:
    try:
        services = snapshots.service_states()
        reason = snapshots.unavailable("service_states")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Remote Registry", f"Could not read: {reason}")]}
        info = services.get("remoteregistry")
        if info is None:
            return {"status": "Not Installed", "color": "green", "available": True,
                    "details": [("Remote Registry", "Not found")], "enabled": False}
        status = str(info.get("status") or "")
        running = "Running" in status or status == "4"
        return {"status": "Running" if running else "Stopped",
                "color": "red" if running else "green", "available": True,
                "details": [("Remote Registry", "Running" if running else "Stopped")], "enabled": running}
    except Exception as exc:
        logger.warning("%s: check failed", "check_remote_registry", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def _telnet_from_disk() -> Optional[Dict[str, Any]]:
    """Is the Telnet Client installed? Its binary is the feature's payload.

    Installing the TelnetClient optional feature puts telnet.exe in System32,
    and removing it takes the file away, so the file answers in 0.039s --
    measured, unelevated -- where the feature list costs 8.10s to build and
    needs elevation. Checked against the authoritative reading: the elevated
    catalog run recorded telnet_client False, and telnet.exe is absent here.

    None when the question could not be answered at all.
    """
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        return None
    # A 64-bit process reads the real System32; this app is 64-bit.
    present = os.path.exists(os.path.join(system_root, "System32", "telnet.exe"))
    if present:
        return {"status": "Enabled", "color": "red", "available": True,
                "details": [("Telnet Client", "Installed"),
                            ("Read from", "System32\\telnet.exe")],
                "enabled": True}
    return {"status": "Not Installed", "color": "green", "available": True,
            "details": [("Telnet Client", "Feature not present"),
                        ("Read from", "System32\\telnet.exe")],
            "enabled": False}


def check_telnet() -> Dict[str, Any]:
    try:
        # Only worth the feature list if somebody has already built it: it
        # distinguishes Disabled from absent, where the binary cannot. Asking
        # for it here is what costs 8.10s.
        if not _sr._feature_list_in_hand():
            cheap = _sr._telnet_from_disk()
            if cheap is not None:
                return cheap

        features = snapshots.optional_features()
        reason = snapshots.unavailable("optional_features")
        if reason is not None:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Telnet Client", f"Could not read: {reason}")]}
        state = features.get("telnetclient")
        if state is None:
            return {"status": "Not Installed", "color": "green", "available": True,
                    "details": [("Telnet Client", "Feature not present")], "enabled": False}
        enabled = "Enabled" in state
        return {"status": "Enabled" if enabled else "Disabled",
                "color": "red" if enabled else "green", "available": True,
                "details": [("Telnet Client", state)], "enabled": enabled}
    except Exception as exc:
        # No reading was taken; `available: False` keeps read() from falling
        # through to read_value and inventing one.
        logger.warning("%s: check failed", "check_telnet", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_smb_signing() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", "RequireSecuritySignature")
        if val is None:
            return {"status": "Not Required", "color": "red",
                    "details": [("SMB Client Signing", "Not configured — not required")], "enabled": False}
        required = val == 1
        return {"status": "Required" if required else "Not Required",
                "color": "green" if required else "red",
                "details": [("SMB Client Signing Required", "Yes" if required else "No")], "enabled": required}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_smb_signing", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_smb_server_signing() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature")
        if val is None:
            return {"status": "Not Required", "color": "red",
                    "details": [("SMB Server Signing", "Not configured — not required")], "enabled": False}
        required = val == 1
        return {"status": "Required" if required else "Not Required",
                "color": "green" if required else "red",
                "details": [("SMB Server Signing Required", "Yes" if required else "No")], "enabled": required}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_smb_server_signing", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_smb_guest_auth() -> Dict[str, Any]:
    """Read SMB insecure guest authentication policy without elevation.

    Stored under HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\AllowInsecureGuestAuth.
    """
    try:
        val = _sr._reg_read(
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
            "AllowInsecureGuestAuth",
        )
        if val is None:
            return {
                "status": "Disabled (default)",
                "color": "green",
                "available": True,
                "enabled": False,
                "details": [("Insecure Guest Logons", "Not configured — disabled by default on modern Windows")],
            }
        allowed = val == 1
        return {
            "status": "Enabled" if allowed else "Disabled",
            "color": "red" if allowed else "green",
            "available": True,
            "enabled": allowed,
            "details": [
                ("Insecure Guest Logons",
                 "Allowed (unauthenticated SMB access permitted)" if allowed else "Disabled")
            ],
        }
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_smb_guest_auth", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_ntlm_level() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel")
        if val is None:
            # No value means Windows' own default, level 3.
            return {"status": "Not Configured", "color": "amber",
                    "available": True, "level": 3,
                    "details": [("NTLM Level", "Default (send NTLMv2)")]}
        labels = {0: "Send LM & NTLM", 1: "Negotiate", 2: "Send NTLM only",
                  3: "NTLMv2 only", 4: "NTLMv2, refuse LM", 5: "NTLMv2, refuse LM & NTLM"}
        label = labels.get(val, f"Unknown ({val})")
        color = "green" if val >= 5 else ("green" if val >= 3 else ("amber" if val >= 1 else "red"))
        return {"available": True, "level": val,
                "status": f"Level {val} — {label}", "color": color,
                "details": [("LM Compatibility Level", f"Level {val} — {label}")]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_ntlm_level", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_network_profile() -> Dict[str, Any]:
    try:
        rc, out, err = _sr._ps("Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select -ExpandProperty NetworkCategory -First 1", timeout=20)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Network Profile",
                                 f"Could not read: {(err or '').strip()[:60]}")]}
        # PowerShell renders the enum by NAME here, so the numeric table this
        # used to consult never matched and every machine read
        # "Unknown (Private)". Both forms are accepted now.
        cat = out.strip()
        by_number = {"0": "Public", "1": "Private", "2": "DomainAuthenticated"}
        label = by_number.get(cat, cat)
        public = label == "Public"
        return {"status": "Public (most secure)" if public else label,
                "color": "green" if public else "amber",
                "available": True, "category": label,
                "details": [("Network Category", label)]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_network_profile", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

#: Get-NetFirewallProfile's DefaultInbound/OutboundAction, read off the live
#: cmdlet's own enum: NotConfigured=0, Allow=2, Block=4. Nothing maps 0 to
#: Allow -- NotConfigured means Windows' default applies, and reading 0 as
#: "allow" put a red "Inbound Allowed" on every machine that had never had
#: an explicit policy set. The label stays direction-agnostic here because
#: Windows' own default is OPPOSITE by direction (block inbound, allow
#: outbound) -- an earlier version hardcoded "(default: block)" onto this
#: dict entry and displayed that same wrong claim on the OUTBOUND row too;
#: `_firewall_default_hint` below adds the correct direction-specific
#: annotation instead.
_FIREWALL_ACTIONS = {0: "Not configured", 2: "Allow", 4: "Block"}


def _firewall_action(raw) -> str:
    if isinstance(raw, str) and not raw.isdigit():
        return raw
    try:
        return _FIREWALL_ACTIONS.get(int(raw), f"Unknown ({raw})")
    except (TypeError, ValueError):
        return f"Unknown ({raw})"


def _firewall_default_hint(action: str, direction_default: str) -> str:
    """`action` with its effective meaning spelled out when Windows' own
    default applies -- `direction_default` is "block" for inbound, "allow"
    for outbound."""
    return f"{action} (default: {direction_default})" if action == "Not configured" else action


def check_firewall_stealth() -> Dict[str, Any]:
    try:
        rc, out, err = _sr._ps("Get-NetFirewallProfile | Select Name,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress", timeout=15)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Firewall profiles",
                                 f"Could not read: {(err or out or '').strip()[:80]}")]}
        data = json.loads(out) if out.strip().startswith("[") else [json.loads(out)]
        details, allowed = [], []
        for prof in data:
            name = prof.get("Name", "?")
            ib = _sr._firewall_action(prof.get("DefaultInboundAction"))
            ob = _sr._firewall_action(prof.get("DefaultOutboundAction"))
            details.append((f"{name} Inbound", _sr._firewall_default_hint(ib, "block")))
            details.append((f"{name} Outbound", _sr._firewall_default_hint(ob, "allow")))
            if ib == "Allow":
                allowed.append(name)
        stealth_ok = not allowed
        return {"status": ("Inbound Blocked (Stealth)" if stealth_ok
                           else "Inbound Allowed on " + ", ".join(allowed)),
                "color": "green" if stealth_ok else "red",
                "available": True, "enabled": stealth_ok, "details": details}
    except Exception as exc:
        logger.warning("%s: check failed", "check_firewall_stealth", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}


def check_firewall_outbound() -> Dict[str, Any]:
    """Default outbound action per profile.

    The OPPOSITE trap from `check_firewall_stealth`'s inbound reading:
    "NotConfigured" means Windows' own default applies, and for OUTBOUND
    that default is ALLOW -- confirmed live, this machine's three profiles
    all report NotConfigured for DefaultOutboundAction, and Windows Firewall
    does not restrict outbound traffic in that state. Reusing the inbound
    comparison (`action == "Allow"`) here would read NotConfigured as
    "blocked" and put a green "Outbound Blocked" on a machine that in fact
    allows everything out -- so only an explicit "Block" counts here.
    """
    try:
        rc, out, err = _sr._ps(
            "Get-NetFirewallProfile | Select Name,DefaultOutboundAction | ConvertTo-Json -Compress", timeout=15)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "available": False,
                    "details": [("Firewall profiles",
                                 f"Could not read: {(err or out or '').strip()[:80]}")]}
        data = json.loads(out) if out.strip().startswith("[") else [json.loads(out)]
        details, open_profiles = [], []
        for prof in data:
            name = prof.get("Name", "?")
            action = _sr._firewall_action(prof.get("DefaultOutboundAction"))
            blocked = action == "Block"
            details.append((name, _sr._firewall_default_hint(action, "allow")))
            if not blocked:
                open_profiles.append(name)
        all_blocked = bool(data) and not open_profiles
        return {"status": ("Outbound Blocked (all profiles)" if all_blocked
                           else "Outbound Allowed on " + ", ".join(open_profiles)),
                "color": "green" if all_blocked else "amber",
                "available": True, "enabled": all_blocked, "details": details}
    except Exception as exc:
        logger.warning("%s: check failed", "check_firewall_outbound", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}


#: HKLM\...\FirewallPolicy is the same branch CLAUDE.md already documents as
#: readable unelevated for firewall rules -- confirmed live 2026-09-28,
#: unelevated, for the `Logging` subkey too: all three profiles read
#: `LogDroppedPackets`=0 (Windows' own shipped default -- logging is off out
#: of the box). Registry, not `Get-NetFirewallProfile`, for the same reason
#: every other writable control in this file is registry-first: BackupService
#: can restore a DWORD exactly and cannot revert a script.
_FIREWALL_LOGGING_KEYS = {
    "Domain": r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging",
    "Private": r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging",
    "Public": r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging",
}


def check_firewall_logging() -> Dict[str, Any]:
    """Whether a connection the firewall dropped is written to pfirewall.log.

    Distinct from every other firewall control here: those decide what gets
    through, this decides whether a block leaves any trace at all. Measured
    live 2026-09-28 (unelevated): all three profiles' `LogDroppedPackets` DWORD
    is absent, which is Windows' own default of 0/off -- a probe the firewall
    blocked today is gone the moment the packet is dropped, nothing to review
    after the fact. A missing value is a definite "off", the same reading
    `check_admin_shares`/`check_smb_signing` give their own absent DWORDs, not
    a refusal -- this branch is confirmed readable without elevation.
    """
    try:
        details, off_profiles = [], []
        for name, key in _FIREWALL_LOGGING_KEYS.items():
            val = _sr._reg_read(key, "LogDroppedPackets")
            logging_on = val == 1
            details.append((f"{name} dropped-packet logging",
                            "On" if logging_on else "Off"))
            if not logging_on:
                off_profiles.append(name)
        all_on = not off_profiles
        return {"status": ("Logging blocked connections (all profiles)" if all_on
                           else "Not logging on " + ", ".join(off_profiles)),
                "color": "green" if all_on else "amber",
                "available": True, "enabled": all_on, "details": details}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_firewall_logging", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}


def check_listening_ports() -> Dict[str, Any]:
    try:
        rc, out, _ = _sr._cmd_run(["netstat", "-an"], timeout=15)
        if rc != 0 or not out:
            return {"status": "Unknown", "color": "amber", "details": [("Ports", "Could not query")]}
        lines = [line for line in out.splitlines() if "LISTENING" in line.upper()]
        count = len(lines)
        color = "green" if count <= 20 else ("amber" if count <= 40 else "red")
        return {"status": f"{count} listening", "color": color,
                "details": [("Listening Ports", str(count))]}
    except Exception as exc:
        logger.warning("%s: check failed", "check_listening_ports", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_rdp_nla() -> Dict[str, Any]:
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
        val = _sr._reg_read(key, "UserAuthentication")
        if val == 1:
            return {"status": "NLA Required", "color": "green",
                    "details": [("RDP NLA", "On — auth before session")], "enabled": True}
        elif val == 0:
            return {"status": "NLA Not Required", "color": "red",
                    "details": [("RDP NLA", "Off — MitM risk")], "enabled": False}
        return {"status": "Not Configured", "color": "amber", "details": [("RDP NLA", "Not set")]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_rdp_nla", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_anonymous_restrict() -> Dict[str, Any]:
    try:
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
        ra = _sr._reg_read(key, "RestrictAnonymous")
        ras = _sr._reg_read(key, "RestrictAnonymousSAM")
        details = [("RestrictAnonymous", "On" if ra == 1 else "Off"),
                   ("RestrictAnonymousSAM", "On" if ras == 1 else "Off")]
        if ra == 1 and ras == 1:
            return {"status": "Fully Restricted", "color": "green",
                    "available": True, "enabled": True, "details": details}
        return {"status": "Partially Restricted" if (ra == 1 or ras == 1) else "Not Restricted",
                "color": "amber" if (ra == 1 or ras == 1) else "red",
                "available": True, "enabled": False, "details": details}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_anonymous_restrict", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_admin_shares() -> Dict[str, Any]:
    try:
        val = _sr._reg_read(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "AutoShareWks")
        if val == 0:
            return {"status": "Disabled", "color": "green",
                    "details": [("Admin Shares (C$, ADMIN$)", "Off")], "enabled": False}
        return {"status": "Enabled", "color": "red",
                "details": [("Admin Shares (C$, ADMIN$)", "On — lateral movement risk")], "enabled": True}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_admin_shares", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}

def check_autorun() -> Dict[str, Any]:
    """Whether AutoRun can still run something from a drive.

    `enabled` means "AutoRun can run", and it used to be present only on the
    fully-disabled path -- so a machine where AutoRun was live read None, and
    the catalog could not tell that apart from a refusal.
    """
    try:
        val = _sr._reg_read(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion"
                        r"\Policies\Explorer", "NoDriveTypeAutoRun")
        if val == 255:
            return {"status": "Disabled (All)", "color": "green",
                    "available": True, "enabled": False,
                    "details": [("AutoRun", "Off on all drive types")]}
        if val is not None:
            return {"status": f"Partial (value={val})", "color": "amber",
                    "available": True, "enabled": True,
                    "details": [("AutoRun", f"NoDriveTypeAutoRun = {val}")]}
        return {"status": "Not Configured", "color": "red",
                "available": True, "enabled": True,
                "details": [("AutoRun", "No policy set, so AutoRun can run")]}
    except RegistryReadError as exc:
        return _sr._registry_unavailable(exc)
    except Exception as exc:
        logger.warning("%s: check failed", "check_autorun", exc_info=True)
        return {"status": "Error", "color": "amber", "available": False, "details": [("Error", f"Could not read: {exc}")]}
