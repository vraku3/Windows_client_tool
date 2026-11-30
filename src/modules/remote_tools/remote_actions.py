"""Qt-free remote-access actions, hardening, and reporting engine.

Strictly standalone Windows 10/11 client / workgroup scope (no AD, Entra ID,
or Intune dependencies). Uses native ``winreg``, ``sc.exe``, ``netsh``, ``net``,
``dism``, and ``psutil`` — zero PyQt6 imports and zero PowerShell dependencies.
"""
from __future__ import annotations

import dataclasses
import json
import logging
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from core.run import run as _core_run

logger = logging.getLogger(__name__)

# Registry paths (HKLM)
_TS_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
_RDP_TCP_KEY = _TS_KEY + r"\WinStations\RDP-Tcp"
_RA_KEY = r"SYSTEM\CurrentControlSet\Control\Remote Assistance"
_WSMAN_CLIENT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client"

# sc.exe exit codes that represent an already-desired state or missing service
_SC_ALREADY_RUNNING = 1056
_SC_SERVICE_DOES_NOT_EXIST = 1060
_SC_NOT_ACTIVE = 1062

_VALID_STARTUP_MAP = {
    "auto": "auto",
    "automatic": "auto",
    "demand": "demand",
    "manual": "demand",
    "disabled": "disabled",
    "delayed-auto": "delayed-auto",
}

_FW_FEATURE_SELECTORS: Dict[str, Tuple[str, str]] = {
    "rdp": ("group", "remote desktop"),
    "assist": ("group", "remote assistance"),
    "winrm": ("group", "Windows Remote Management"),
    "ssh": ("name", "OpenSSH-Server-In-TCP"),
}

_ALL_INTERFACE_ADDRS = frozenset({"0.0.0.0", "::", ""})

_LOCKOUT_RE = re.compile(r"^\s*Lockout\s+threshold\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
_DASH_LINE_RE = re.compile(r"^-{5,}\s*$")


@dataclass
class ActionResult:
    ok: bool
    message: str
    details: str = ""


# ------------------------------------------------------------------ helpers

def _run_cmd(argv: Sequence[str], timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    """Invoke a native Windows CLI tool via ``core.run.run`` without raising OSError."""
    try:
        return _core_run(argv, timeout=timeout)
    except OSError as exc:
        logger.warning("Command failed to launch (%s): %s", argv[0] if argv else "", exc)
        return subprocess.CompletedProcess(list(argv), 1, "", str(exc))


def _cmd_output(proc: subprocess.CompletedProcess[str]) -> str:
    parts = [p.strip() for p in (proc.stdout or "", proc.stderr or "") if p and p.strip()]
    return "\n".join(parts)


def _record_backup(backup: Any, label: str, steps: Optional[list] = None) -> Optional[str]:
    """Create a restore point if ``backup`` is provided; never raises."""
    if backup is None:
        return None
    rp_id: Optional[str] = None
    try:
        create_rp = getattr(backup, "create_restore_point", None)
        if callable(create_rp):
            rp_id = create_rp(label, "remote_tools")
        if steps and rp_id:
            record_steps = getattr(backup, "record_steps", None)
            if callable(record_steps):
                record_steps(label.lower().replace(" ", "_"), steps, rp_id)
    except Exception as exc:
        logger.warning("Backup recording skipped for %r: %s", label, exc)
    return rp_id


def _write_reg_dword(subkey: str, name: str, value: int) -> Tuple[bool, str]:
    import winreg
    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            subkey,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))
        return True, f"HKLM\\{subkey}\\{name} = {int(value)}"
    except OSError as exc:
        logger.warning("Failed writing HKLM\\%s\\%s: %s", subkey, name, exc)
        return False, f"Registry write failed for {name}: {exc}"


def _read_reg_str(subkey: str, name: str) -> Tuple[bool, str, str]:
    """Return ``(ok, value, error)``. Missing value returns ``(True, "", "")``."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
            try:
                val, _ = winreg.QueryValueEx(key, name)
                return True, str(val), ""
            except FileNotFoundError:
                return True, "", ""
    except FileNotFoundError:
        return True, "", ""
    except OSError as exc:
        logger.warning("Failed reading HKLM\\%s\\%s: %s", subkey, name, exc)
        return False, "", str(exc)


def _write_reg_str(subkey: str, name: str, value: str) -> Tuple[bool, str]:
    import winreg
    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            subkey,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))
        return True, f"HKLM\\{subkey}\\{name} = {value!r}"
    except OSError as exc:
        logger.warning("Failed writing HKLM\\%s\\%s: %s", subkey, name, exc)
        return False, f"Registry write failed for {name}: {exc}"


def _sc_config_start(service: str, start_type: str) -> Tuple[bool, int, str]:
    proc = _run_cmd(["sc.exe", "config", service, "start=", start_type])
    out = _cmd_output(proc)
    return proc.returncode == 0, proc.returncode, out


def _sc_start(service: str) -> Tuple[bool, int, str]:
    proc = _run_cmd(["sc.exe", "start", service])
    out = _cmd_output(proc)
    ok = proc.returncode in (0, _SC_ALREADY_RUNNING)
    return ok, proc.returncode, out


def _sc_stop(service: str) -> Tuple[bool, int, str]:
    proc = _run_cmd(["sc.exe", "stop", service])
    out = _cmd_output(proc)
    ok = proc.returncode in (0, _SC_NOT_ACTIVE)
    return ok, proc.returncode, out


def _netsh_set_fw_group(group: str, enable: bool) -> Tuple[bool, str]:
    flag = "Yes" if enable else "No"
    proc = _run_cmd([
        "netsh", "advfirewall", "firewall", "set", "rule",
        f"group={group}", "new", f"enable={flag}",
    ])
    out = _cmd_output(proc)
    if proc.returncode == 0:
        return True, f"Firewall group '{group}' set enable={flag}"
    if not enable and "no rules match" in out.lower():
        return True, f"Firewall group '{group}': no matching rules to disable"
    return False, f"Firewall group '{group}' failed (rc={proc.returncode}): {out}"


def _netsh_set_fw_name(name: str, enable: bool) -> Tuple[bool, str, bool]:
    """Toggle a firewall rule by name. Returns ``(ok, detail, not_found)``."""
    flag = "Yes" if enable else "No"
    proc = _run_cmd([
        "netsh", "advfirewall", "firewall", "set", "rule",
        f"name={name}", "new", f"enable={flag}",
    ])
    out = _cmd_output(proc)
    if proc.returncode == 0:
        return True, f"Firewall rule '{name}' set enable={flag}", False
    not_found = "no rules match" in out.lower()
    if not enable and not_found:
        return True, f"Firewall rule '{name}': no matching rule to disable", True
    return False, f"Firewall rule '{name}' failed (rc={proc.returncode}): {out}", not_found


# --------------------------------------------------------------- 1. RDP

def toggle_rdp(enable: bool, backup: Any = None) -> ActionResult:
    """Enable or disable Remote Desktop (registry, TermService, Firewall)."""
    action_label = "Enable Remote Desktop" if enable else "Disable Remote Desktop"
    _record_backup(backup, action_label)

    notes: List[str] = []
    errors: List[str] = []

    reg_ok, reg_msg = _write_reg_dword(_TS_KEY, "fDenyTSConnections", 0 if enable else 1)
    (notes if reg_ok else errors).append(reg_msg)

    if enable:
        cfg_ok, cfg_rc, cfg_out = _sc_config_start("TermService", "auto")
        if cfg_ok:
            notes.append("TermService start type set to auto")
        else:
            errors.append(f"sc config TermService failed (rc={cfg_rc}): {cfg_out}")
        svc_ok, svc_rc, svc_out = _sc_start("TermService")
        if svc_ok:
            notes.append("TermService started" if svc_rc == 0 else "TermService already running")
        else:
            errors.append(f"sc start TermService failed (rc={svc_rc}): {svc_out}")
    else:
        svc_ok, svc_rc, svc_out = _sc_stop("TermService")
        if svc_ok:
            notes.append("TermService stopped" if svc_rc == 0 else "TermService already stopped")
        elif svc_rc == _SC_SERVICE_DOES_NOT_EXIST:
            notes.append("TermService not installed")
        else:
            errors.append(f"sc stop TermService failed (rc={svc_rc}): {svc_out}")

    fw_ok, fw_msg = _netsh_set_fw_group("remote desktop", enable)
    (notes if fw_ok else errors).append(fw_msg)

    ok = not errors
    state_word = "enabled" if enable else "disabled"
    msg = (
        f"Remote Desktop {state_word}."
        if ok else
        f"Remote Desktop {state_word} with errors ({len(errors)} failed step(s))."
    )
    return ActionResult(ok=ok, message=msg, details="\n".join(notes + errors))


# --------------------------------------------------- 2. Remote Assistance

def toggle_remote_assistance(
    enable: bool,
    full_control: Optional[bool] = None,
    backup: Any = None,
) -> ActionResult:
    """Enable or disable Windows Remote Assistance and optional full control."""
    action_label = "Enable Remote Assistance" if enable else "Disable Remote Assistance"
    _record_backup(backup, action_label)

    notes: List[str] = []
    errors: List[str] = []

    ok_help, msg_help = _write_reg_dword(_RA_KEY, "fAllowToGetHelp", 1 if enable else 0)
    (notes if ok_help else errors).append(msg_help)

    if full_control is not None:
        ok_fc, msg_fc = _write_reg_dword(_RA_KEY, "fAllowFullControl", 1 if full_control else 0)
        (notes if ok_fc else errors).append(msg_fc)

    fw_ok, fw_msg = _netsh_set_fw_group("remote assistance", enable)
    (notes if fw_ok else errors).append(fw_msg)

    ok = not errors
    state_word = "enabled" if enable else "disabled"
    msg = (
        f"Remote Assistance {state_word}."
        if ok else
        f"Remote Assistance {state_word} with errors ({len(errors)} failed step(s))."
    )
    return ActionResult(ok=ok, message=msg, details="\n".join(notes + errors))


# ----------------------------------------------------------- 3. OpenSSH

def toggle_openssh(
    enable: bool,
    startup: str = "auto",
    backup: Any = None,
) -> ActionResult:
    """Start/stop OpenSSH Server (sshd), set startup type, and toggle port 22 firewall."""
    start_norm = _VALID_STARTUP_MAP.get(startup.strip().lower()) if isinstance(startup, str) else None
    if enable and start_norm is None:
        return ActionResult(
            ok=False,
            message=f"Invalid startup type: {startup!r}.",
            details="Expected one of: auto, demand, manual, disabled, delayed-auto.",
        )

    action_label = "Enable OpenSSH Server" if enable else "Disable OpenSSH Server"
    _record_backup(backup, action_label)

    notes: List[str] = []
    errors: List[str] = []

    if enable:
        cfg_ok, cfg_rc, cfg_out = _sc_config_start("sshd", start_norm or "auto")
        if cfg_rc == _SC_SERVICE_DOES_NOT_EXIST:
            return ActionResult(
                ok=False,
                message="OpenSSH Server (sshd) is not installed.",
                details=cfg_out,
            )
        if cfg_ok:
            notes.append(f"sshd start type set to {start_norm}")
        else:
            errors.append(f"sc config sshd failed (rc={cfg_rc}): {cfg_out}")

        svc_ok, svc_rc, svc_out = _sc_start("sshd")
        if svc_ok:
            notes.append("sshd started" if svc_rc == 0 else "sshd already running")
        else:
            errors.append(f"sc start sshd failed (rc={svc_rc}): {svc_out}")

        fw_ok, fw_msg, not_found = _netsh_set_fw_name("OpenSSH-Server-In-TCP", True)
        if fw_ok:
            notes.append(fw_msg)
        elif not_found:
            add_proc = _run_cmd([
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=OpenSSH-Server-In-TCP", "dir=in", "action=allow",
                "protocol=TCP", "localport=22",
            ])
            if add_proc.returncode == 0:
                notes.append("Added inbound TCP port 22 firewall rule 'OpenSSH-Server-In-TCP'")
            else:
                errors.append(
                    f"Failed adding OpenSSH firewall rule (rc={add_proc.returncode}): {_cmd_output(add_proc)}"
                )
        else:
            errors.append(fw_msg)
    else:
        svc_ok, svc_rc, svc_out = _sc_stop("sshd")
        if svc_rc == _SC_SERVICE_DOES_NOT_EXIST:
            notes.append("sshd service is not installed")
        elif svc_ok:
            notes.append("sshd stopped" if svc_rc == 0 else "sshd already stopped")
            cfg_ok, cfg_rc, cfg_out = _sc_config_start("sshd", "disabled")
            if cfg_ok:
                notes.append("sshd start type set to disabled")
            else:
                errors.append(f"sc config sshd disabled failed (rc={cfg_rc}): {cfg_out}")
        else:
            errors.append(f"sc stop sshd failed (rc={svc_rc}): {svc_out}")

        fw_ok, fw_msg, _ = _netsh_set_fw_name("OpenSSH-Server-In-TCP", False)
        (notes if fw_ok else errors).append(fw_msg)

    ok = not errors
    state_word = "enabled" if enable else "disabled"
    msg = (
        f"OpenSSH Server {state_word}."
        if ok else
        f"OpenSSH Server {state_word} with errors ({len(errors)} failed step(s))."
    )
    return ActionResult(ok=ok, message=msg, details="\n".join(notes + errors))


def install_openssh_server(backup: Any = None) -> ActionResult:
    """Install the Windows OpenSSH Server optional capability via DISM."""
    _record_backup(backup, "Install OpenSSH Server")
    proc = _run_cmd(
        ["dism", "/Online", "/Add-Capability", "/CapabilityName:OpenSSH.Server~~~~0.0.1.0"],
        timeout=300.0,
    )
    out = _cmd_output(proc)
    if proc.returncode == 0:
        return ActionResult(ok=True, message="OpenSSH Server capability installed.", details=out)
    return ActionResult(
        ok=False,
        message=f"OpenSSH Server installation failed (exit code {proc.returncode}).",
        details=out,
    )


# ------------------------------------------------------------- 4. WinRM

def toggle_winrm(enable: bool, backup: Any = None) -> ActionResult:
    """Start/stop WinRM service and toggle Windows Remote Management firewall group."""
    action_label = "Enable WinRM" if enable else "Disable WinRM"
    _record_backup(backup, action_label)

    notes: List[str] = []
    errors: List[str] = []

    if enable:
        cfg_ok, cfg_rc, cfg_out = _sc_config_start("WinRM", "auto")
        if cfg_ok:
            notes.append("WinRM start type set to auto")
        else:
            errors.append(f"sc config WinRM failed (rc={cfg_rc}): {cfg_out}")

        svc_ok, svc_rc, svc_out = _sc_start("WinRM")
        if svc_ok:
            notes.append("WinRM started" if svc_rc == 0 else "WinRM already running")
        else:
            errors.append(f"sc start WinRM failed (rc={svc_rc}): {svc_out}")
    else:
        svc_ok, svc_rc, svc_out = _sc_stop("WinRM")
        if svc_ok:
            notes.append("WinRM stopped" if svc_rc == 0 else "WinRM already stopped")
        elif svc_rc == _SC_SERVICE_DOES_NOT_EXIST:
            notes.append("WinRM service not installed")
        else:
            errors.append(f"sc stop WinRM failed (rc={svc_rc}): {svc_out}")

        if svc_rc != _SC_SERVICE_DOES_NOT_EXIST:
            cfg_ok, cfg_rc, cfg_out = _sc_config_start("WinRM", "disabled")
            if cfg_ok:
                notes.append("WinRM start type set to disabled")
            else:
                errors.append(f"sc config WinRM disabled failed (rc={cfg_rc}): {cfg_out}")

    fw_ok, fw_msg = _netsh_set_fw_group("Windows Remote Management", enable)
    (notes if fw_ok else errors).append(fw_msg)

    ok = not errors
    state_word = "enabled" if enable else "disabled"
    msg = (
        f"WinRM {state_word}."
        if ok else
        f"WinRM {state_word} with errors ({len(errors)} failed step(s))."
    )
    return ActionResult(ok=ok, message=msg, details="\n".join(notes + errors))


# --------------------------------------------------------- 5. Harden RDP

def harden_rdp(backup: Any = None) -> ActionResult:
    """Enforce NLA, TLS-only security layer, High encryption, and encrypted RA tickets."""
    _record_backup(backup, "Harden RDP and Remote Assistance")

    writes = (
        (_RDP_TCP_KEY, "UserAuthentication", 1),
        (_RDP_TCP_KEY, "SecurityLayer", 2),
        (_RDP_TCP_KEY, "MinEncryptionLevel", 3),
        (_RA_KEY, "CreateEncryptedOnlyTickets", 1),
    )

    notes: List[str] = []
    errors: List[str] = []
    for subkey, name, val in writes:
        ok_w, msg_w = _write_reg_dword(subkey, name, val)
        (notes if ok_w else errors).append(msg_w)

    ok = not errors
    msg = (
        "RDP and Remote Assistance security settings hardened (NLA, TLS, High encryption, encrypted tickets)."
        if ok else
        f"Hardening completed with {len(errors)} error(s)."
    )
    return ActionResult(ok=ok, message=msg, details="\n".join(notes + errors))


# ----------------------------------------------------- 6. Change RDP Port

def change_rdp_port(port: int, backup: Any = None) -> ActionResult:
    """Change the RDP listening port, add TCP/UDP firewall rules, and restart TermService."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535):
        return ActionResult(
            ok=False,
            message=f"Invalid RDP port {port!r}: must be an integer between 1024 and 65535.",
        )

    _record_backup(backup, f"Change RDP port to {port}")

    notes: List[str] = []
    errors: List[str] = []

    reg_ok, reg_msg = _write_reg_dword(_RDP_TCP_KEY, "PortNumber", port)
    (notes if reg_ok else errors).append(reg_msg)
    if not reg_ok:
        return ActionResult(ok=False, message="Failed to write RDP PortNumber.", details=reg_msg)

    rule_name = f"WinClientTool RDP Custom Port {port}"
    for proto in ("TCP", "UDP"):
        proc = _run_cmd([
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}", "dir=in", "action=allow",
            f"protocol={proto}", f"localport={port}",
        ])
        if proc.returncode == 0:
            notes.append(f"Added inbound {proto} firewall rule '{rule_name}' (port {port})")
        else:
            errors.append(
                f"Failed adding {proto} firewall rule '{rule_name}' (rc={proc.returncode}): {_cmd_output(proc)}"
            )

    stop_ok, stop_rc, stop_out = _sc_stop("TermService")
    if stop_ok:
        notes.append("TermService stopped" if stop_rc == 0 else "TermService was not running")
    else:
        errors.append(f"sc stop TermService failed (rc={stop_rc}): {stop_out}")

    start_ok, start_rc, start_out = _sc_start("TermService")
    if start_ok:
        notes.append("TermService started" if start_rc == 0 else "TermService already running")
    else:
        errors.append(f"sc start TermService failed (rc={start_rc}): {start_out}")

    ok = not errors
    msg = (
        f"RDP port changed to {port}, firewall rules added, and TermService restarted."
        if ok else
        f"RDP port changed to {port} with {len(errors)} error(s)."
    )
    return ActionResult(ok=ok, message=msg, details="\n".join(notes + errors))


# --------------------------------------------------- 7. Lockdown All Remote

def lockdown_all_remote(backup: Any = None) -> ActionResult:
    """Disable RDP, Remote Assistance, OpenSSH Server, and WinRM in one action."""
    _record_backup(backup, "Lockdown All Remote Access")

    steps = (
        ("RDP", toggle_rdp(False, backup=None)),
        ("Remote Assistance", toggle_remote_assistance(False, full_control=False, backup=None)),
        ("OpenSSH", toggle_openssh(False, backup=None)),
        ("WinRM", toggle_winrm(False, backup=None)),
    )

    failed = [name for name, res in steps if not res.ok]
    detail_lines: List[str] = []
    for name, res in steps:
        tag = "OK" if res.ok else "FAIL"
        detail_lines.append(f"[{tag}] {name}: {res.message}")
        if res.details:
            for line in res.details.splitlines():
                detail_lines.append(f"    {line}")

    ok = not failed
    msg = (
        "All remote access services disabled (RDP, Remote Assistance, OpenSSH, WinRM)."
        if ok else
        f"Lockdown finished with failures in: {', '.join(failed)}."
    )
    return ActionResult(ok=ok, message=msg, details="\n".join(detail_lines))


# --------------------------------------------- 8. Restrict Firewall LAN Only

def restrict_firewall_lan_only(feature: str, backup: Any = None) -> ActionResult:
    """Restrict inbound firewall rules for a remote feature to ``localsubnet``."""
    key = feature.strip().lower() if isinstance(feature, str) else ""
    selector = _FW_FEATURE_SELECTORS.get(key)
    if selector is None:
        return ActionResult(
            ok=False,
            message=f"Unknown feature {feature!r}.",
            details="Supported features: rdp, ssh, winrm, assist.",
        )

    _record_backup(backup, f"Restrict {key} firewall to LAN only")

    sel_type, sel_val = selector
    proc = _run_cmd([
        "netsh", "advfirewall", "firewall", "set", "rule",
        f"{sel_type}={sel_val}", "new", "remoteip=localsubnet",
    ])
    out = _cmd_output(proc)
    if proc.returncode == 0:
        return ActionResult(
            ok=True,
            message=f"Restricted {key.upper()} firewall rules to local subnet (LAN only).",
            details=out,
        )
    return ActionResult(
        ok=False,
        message=f"Failed to restrict {key.upper()} firewall rules (exit code {proc.returncode}).",
        details=out,
    )


# ------------------------------------------- 9. Remote Desktop Users Group

def _validate_username(username: str) -> Optional[str]:
    if not isinstance(username, str) or not username.strip():
        return "Username must be a non-empty string."
    cleaned = username.strip()
    if cleaned.startswith("/") or any(ord(ch) < 32 for ch in cleaned):
        return f"Invalid username: {username!r}."
    return None


def _parse_net_localgroup_members(stdout: str) -> List[str]:
    members: List[str] = []
    in_members = False
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not in_members:
            if _DASH_LINE_RE.match(line):
                in_members = True
            continue
        if not line:
            continue
        if line.lower().startswith("the command completed"):
            break
        members.append(line)
    return members


def list_rdp_users() -> Tuple[bool, List[str], str]:
    """List members of the local ``Remote Desktop Users`` group."""
    proc = _run_cmd(["net", "localgroup", "Remote Desktop Users"])
    if proc.returncode != 0:
        return False, [], _cmd_output(proc) or f"net localgroup failed (rc={proc.returncode})"
    return True, _parse_net_localgroup_members(proc.stdout or ""), ""


def add_rdp_user(username: str, backup: Any = None) -> ActionResult:
    """Add a local user to the ``Remote Desktop Users`` group."""
    err = _validate_username(username)
    if err:
        return ActionResult(ok=False, message=err)
    user = username.strip()
    _record_backup(backup, f"Add RDP user {user}")
    proc = _run_cmd(["net", "localgroup", "Remote Desktop Users", user, "/add"])
    out = _cmd_output(proc)
    if proc.returncode == 0:
        return ActionResult(ok=True, message=f"Added '{user}' to Remote Desktop Users.", details=out)
    return ActionResult(
        ok=False,
        message=f"Failed to add '{user}' to Remote Desktop Users (exit code {proc.returncode}).",
        details=out,
    )


def remove_rdp_user(username: str, backup: Any = None) -> ActionResult:
    """Remove a local user from the ``Remote Desktop Users`` group."""
    err = _validate_username(username)
    if err:
        return ActionResult(ok=False, message=err)
    user = username.strip()
    _record_backup(backup, f"Remove RDP user {user}")
    proc = _run_cmd(["net", "localgroup", "Remote Desktop Users", user, "/delete"])
    out = _cmd_output(proc)
    if proc.returncode == 0:
        return ActionResult(ok=True, message=f"Removed '{user}' from Remote Desktop Users.", details=out)
    return ActionResult(
        ok=False,
        message=f"Failed to remove '{user}' from Remote Desktop Users (exit code {proc.returncode}).",
        details=out,
    )


# -------------------------------------------- 10. WinRM TrustedHosts

def get_winrm_trusted_hosts() -> Tuple[bool, str, bool]:
    """Read WinRM Client ``TrustedHosts``. Returns ``(ok, value, has_wildcard)``."""
    ok, value, _err = _read_reg_str(_WSMAN_CLIENT_KEY, "TrustedHosts")
    if not ok:
        return False, "", False
    has_wildcard = "*" in value
    return True, value, has_wildcard


def set_winrm_trusted_hosts(hosts: str, backup: Any = None) -> ActionResult:
    """Write WinRM Client ``TrustedHosts`` (comma-separated hostnames/IPs or empty string)."""
    if not isinstance(hosts, str):
        return ActionResult(ok=False, message="TrustedHosts value must be a string.")
    cleaned = ",".join(part.strip() for part in hosts.split(",") if part.strip())
    _record_backup(backup, "Set WinRM TrustedHosts")
    ok, msg = _write_reg_str(_WSMAN_CLIENT_KEY, "TrustedHosts", cleaned)
    if ok:
        summary = (
            "Cleared WinRM TrustedHosts."
            if not cleaned else
            f"Updated WinRM TrustedHosts to: {cleaned}"
        )
        return ActionResult(ok=True, message=summary, details=msg)
    return ActionResult(ok=False, message="Failed to update WinRM TrustedHosts.", details=msg)


# ---------------------------------------------- 11. Account Lockout Policy

def check_lockout_policy() -> Dict[str, Any]:
    """Parse ``net accounts`` for the local account lockout threshold."""
    proc = _run_cmd(["net", "accounts"])
    raw = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
    if proc.returncode != 0:
        return {
            "threshold": None,
            "warning": f"Could not query account lockout policy (exit code {proc.returncode}).",
            "raw": raw.strip(),
        }

    m = _LOCKOUT_RE.search(raw)
    if not m:
        return {
            "threshold": None,
            "warning": "Could not parse Lockout threshold from net accounts output.",
            "raw": raw.strip(),
        }

    val_text = m.group(1).strip()
    if val_text.lower() == "never":
        return {
            "threshold": None,
            "warning": (
                "Account lockout threshold is 'Never' — remote login endpoints have no "
                "brute-force lockout protection."
            ),
            "raw": raw.strip(),
        }

    try:
        threshold = int(val_text)
    except ValueError:
        return {
            "threshold": None,
            "warning": f"Unrecognized lockout threshold value: {val_text!r}.",
            "raw": raw.strip(),
        }

    warning = ""
    if threshold <= 0:
        warning = "Account lockout threshold is disabled (0) — no brute-force lockout protection."
    elif threshold > 10:
        warning = (
            f"Account lockout threshold is high ({threshold} attempts); "
            "consider lowering to 5-10."
        )
    return {"threshold": threshold, "warning": warning, "raw": raw.strip()}


# -------------------------------------------- 12. Listener Interface Bindings

def is_exposed_all_interfaces(addresses: Sequence[str]) -> bool:
    """Return True if any address binds to all IPv4/IPv6 interfaces."""
    return any(addr in _ALL_INTERFACE_ADDRS for addr in addresses)


def check_listener_bindings(
    ports: Sequence[int] = (3389, 22, 5985, 5986),
) -> Dict[int, List[str]]:
    """Return listening TCP local addresses per requested port via ``psutil``."""
    import psutil

    result: Dict[int, List[str]] = {int(p): [] for p in ports}
    port_set = set(result.keys())
    try:
        conns = psutil.net_connections(kind="tcp")
    except (psutil.AccessDenied, OSError) as exc:
        logger.warning("Cannot enumerate TCP listener bindings: %s", exc)
        return result

    seen: Dict[int, set[str]] = {p: set() for p in port_set}
    for conn in conns:
        if conn.status != psutil.CONN_LISTEN or not conn.laddr:
            continue
        p = conn.laddr.port
        if p in port_set:
            seen[p].add(conn.laddr.ip)

    for p, addrs in seen.items():
        result[p] = sorted(addrs)
    return result


# -------------------------------------------- 13. Exposure Report Export

def _serialize_item(item: Any) -> Any:
    if dataclasses.is_dataclass(item) and not isinstance(item, type):
        return dataclasses.asdict(item)
    return item


def export_exposure_report(
    rows: Iterable[Any],
    third_party: Optional[Sequence[Any]] = None,
    vpn_ifaces: Optional[Sequence[Any]] = None,
    bindings: Optional[Dict[int, List[str]]] = None,
    fmt: str = "json",
) -> str:
    """Export remote-access exposure audit data as clean JSON or Markdown."""
    norm_fmt = fmt.strip().lower() if isinstance(fmt, str) else ""
    if norm_fmt not in ("json", "markdown", "md"):
        raise ValueError(f"Unsupported report format {fmt!r}; expected 'json' or 'markdown'.")

    ser_rows = [_serialize_item(r) for r in rows]
    ser_tp = [_serialize_item(x) for x in (third_party or [])]
    ser_vpn = [_serialize_item(x) for x in (vpn_ifaces or [])]
    ser_bindings: Dict[str, Dict[str, Any]] = {}
    for port, addrs in sorted((bindings or {}).items()):
        addr_list = list(addrs)
        ser_bindings[str(port)] = {
            "addresses": addr_list,
            "listening": bool(addr_list),
            "exposed_all_interfaces": is_exposed_all_interfaces(addr_list),
        }

    generated_at = datetime.now(timezone.utc).isoformat()

    if norm_fmt == "json":
        payload = {
            "generated_at": generated_at,
            "rows": ser_rows,
            "third_party": ser_tp,
            "vpn_ifaces": ser_vpn,
            "bindings": ser_bindings,
        }
        return json.dumps(payload, indent=2)

    lines: List[str] = [
        "# Remote Access Exposure Report",
        "",
        f"Generated: `{generated_at}`",
        "",
        "## Native Remote Access Services",
        "",
        "| Feature | Status | Severity | Summary |",
        "| --- | --- | --- | --- |",
    ]
    for r in ser_rows:
        feat = r.get("feature", "") if isinstance(r, dict) else str(r)
        status = r.get("status", "") if isinstance(r, dict) else ""
        sev = r.get("severity", "") if isinstance(r, dict) else ""
        summary = (r.get("summary", "") if isinstance(r, dict) else "").replace("|", "\\|")
        lines.append(f"| {feat} | {status} | {sev} | {summary} |")

    findings_present = False
    for r in ser_rows:
        if isinstance(r, dict) and r.get("findings"):
            if not findings_present:
                lines.extend(["", "### Findings", ""])
                findings_present = True
            feat = r.get("feature", "")
            for f in r["findings"]:
                lines.append(f"- **{feat}**: {f}")

    if ser_bindings:
        lines.extend([
            "",
            "## Listener Bindings",
            "",
            "| Port | Addresses | Exposure |",
            "| --- | --- | --- |",
        ])
        for port_str, info in ser_bindings.items():
            addrs = ", ".join(info["addresses"]) if info["addresses"] else "(not listening)"
            if not info["listening"]:
                exp = "Not listening"
            elif info["exposed_all_interfaces"]:
                exp = "All interfaces"
            else:
                exp = "Restricted / loopback"
            lines.append(f"| {port_str} | {addrs} | {exp} |")

    if ser_tp:
        lines.extend(["", "## Third-Party Remote Tools", ""])
        for item in ser_tp:
            if isinstance(item, dict):
                name = item.get("name", item.get("service", str(item)))
                status = item.get("status", "")
                lines.append(f"- **{name}**{f' ({status})' if status else ''}")
            else:
                lines.append(f"- {item}")

    if ser_vpn:
        lines.extend(["", "## VPN / Tunnel Interfaces", ""])
        for iface in ser_vpn:
            if isinstance(iface, dict):
                name = iface.get("name", str(iface))
                addr = iface.get("address", "")
                lines.append(f"- **{name}**{f': {addr}' if addr else ''}")
            else:
                lines.append(f"- {iface}")

    return "\n".join(lines) + "\n"
