"""Qt-free Wake-on-LAN Pro engine: saved devices, magic packets, WoL readiness, remote power actions.

Strictly standalone Windows 10/11 client / workgroup scope.
"""
from __future__ import annotations

import json
import logging
import os
import re
import socket
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from core.system_paths import powershell_exe

logger = logging.getLogger(__name__)

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_POWER_REG_PATH = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_USER_RE = re.compile(r"^[A-Za-z0-9._\\@-]+$")


@dataclass
class WolDevice:
    """A bookmarked Wake-on-LAN target device."""

    name: str
    mac: str
    ip: str = ""
    broadcast: str = "255.255.255.255"
    port: int = 9
    auto_connect: str = ""  # "" | "rdp" | "ssh"


@dataclass
class WolReadinessReport:
    """Local PC Wake-on-LAN readiness inspection report."""

    fast_startup_enabled: Optional[bool]
    nic_wol_settings: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    ready: Optional[bool] = None


def default_wol_devices_path() -> Path:
    """Return `%APPDATA%/WindowsTweaker/wol_devices.json`."""
    appdata = os.environ.get("APPDATA") or str(Path.home())
    return Path(appdata) / "WindowsTweaker" / "wol_devices.json"


def normalize_mac(mac: str) -> str:
    """Validate and normalize a MAC address to `AA:BB:CC:DD:EE:FF`."""
    clean = re.sub(r"[^0-9a-fA-F]", "", (mac or "").strip())
    if len(clean) != 12:
        raise ValueError(f"Invalid MAC address: {mac!r}")
    # Verify hex validity
    bytes.fromhex(clean)
    upper = clean.upper()
    return ":".join(upper[i:i + 2] for i in range(0, 12, 2))


def build_magic_packet(mac: str) -> bytes:
    """Build the 102-byte Wake-on-LAN magic packet for `mac`."""
    norm = normalize_mac(mac)
    mac_bytes = bytes.fromhex(norm.replace(":", ""))
    return b"\xff" * 6 + mac_bytes * 16


def load_wol_devices(path: Optional[Path | str] = None) -> List[WolDevice]:
    """Load saved WoL devices from JSON file."""
    target = Path(path) if path is not None else default_wol_devices_path()
    if not target.exists():
        return []
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Failed to load WoL devices from %s: %s", target, exc)
        return []
    if not isinstance(raw, list):
        return []

    devices: List[WolDevice] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "")).strip()
        mac = str(entry.get("mac", "")).strip()
        if not mac:
            continue
        auto = str(entry.get("auto_connect", "")).strip().lower()
        if auto not in ("", "rdp", "ssh"):
            auto = ""
        try:
            port = int(entry.get("port", 9))
        except (TypeError, ValueError):
            port = 9
        devices.append(
            WolDevice(
                name=name or mac,
                mac=mac,
                ip=str(entry.get("ip", "")).strip(),
                broadcast=str(entry.get("broadcast", "255.255.255.255")).strip() or "255.255.255.255",
                port=port if port in (7, 9) or 1 <= port <= 65535 else 9,
                auto_connect=auto,
            )
        )
    return devices


def save_wol_devices(devices: List[WolDevice], path: Optional[Path | str] = None) -> None:
    """Persist saved WoL devices to JSON file."""
    target = Path(path) if path is not None else default_wol_devices_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = [asdict(d) for d in devices]
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def send_magic_packet(
    mac: str,
    broadcast: str = "255.255.255.255",
    port: int = 9,
    source_ip: Optional[str] = None,
) -> None:
    """Send a 102-byte Wake-on-LAN UDP magic packet."""
    magic = build_magic_packet(mac)
    dest_ip = (broadcast or "255.255.255.255").strip()
    dest_port = int(port)
    if not (1 <= dest_port <= 65535):
        raise ValueError(f"Invalid UDP port: {port!r}")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if source_ip and source_ip.strip():
            sock.bind((source_ip.strip(), 0))
        sock.sendto(magic, (dest_ip, dest_port))


def _read_fast_startup_registry() -> Optional[bool]:
    """Read HKLM\\...\\Session Manager\\Power\\HiberbootEnabled via winreg."""
    try:
        import winreg
    except ImportError:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _POWER_REG_PATH) as key:
            val, _rtype = winreg.QueryValueEx(key, "HiberbootEnabled")
            return bool(int(val))
    except FileNotFoundError:
        return False
    except (OSError, ValueError) as exc:
        logger.debug("Could not read HiberbootEnabled: %s", exc)
        return None


def _query_nic_wol_properties() -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Query NIC Wake-on-LAN advanced properties using ConstrainedLanguage-safe PowerShell."""
    ps_cmd = (
        "Get-NetAdapterAdvancedProperty -Name '*' -ErrorAction SilentlyContinue "
        "| Where-Object { $_.DisplayName -match 'Wake|Magic|WOL|Energy Efficient' } "
        "| Select-Object Name, DisplayName, DisplayValue "
        "| ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            [powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            creationflags=_CREATE_NO_WINDOW,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], f"Could not query NIC advanced properties: {exc}"

    stderr = (proc.stderr or "").strip()
    if proc.returncode != 0 and not (proc.stdout or "").strip():
        if "PSSecurityException" in stderr or "ConstrainedLanguage" in stderr:
            return [], "PowerShell restricted by execution policy or Constrained Language mode."
        return [], stderr or "Failed to query NIC advanced properties."

    raw = (proc.stdout or "").strip()
    if not raw:
        return [], None

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return [], f"Unexpected output from Get-NetAdapterAdvancedProperty: {exc}"

    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        return [], None

    items: List[Dict[str, Any]] = []
    for row in parsed:
        if not isinstance(row, dict):
            continue
        items.append({
            "adapter": str(row.get("Name", "")).strip(),
            "property": str(row.get("DisplayName", "")).strip(),
            "value": str(row.get("DisplayValue", "")).strip(),
        })
    return items, None


def check_local_wol_readiness() -> WolReadinessReport:
    """Check whether this PC is configured to receive Wake-on-LAN magic packets."""
    fast_startup = _read_fast_startup_registry()
    nic_settings, nic_err = _query_nic_wol_properties()
    warnings: List[str] = []

    if fast_startup is True:
        warnings.append(
            "Windows Fast Startup (HiberbootEnabled=1) is enabled. Shutting down enters "
            "S4 hibernation, which blocks Wake-on-LAN on most network adapters."
        )
    elif fast_startup is None:
        warnings.append("Could not read Windows Fast Startup registry setting.")

    if nic_err:
        warnings.append(nic_err)

    disabled_magic = False
    enabled_magic = False
    for entry in nic_settings:
        prop_lower = entry.get("property", "").lower()
        val_lower = entry.get("value", "").lower()
        if "magic" in prop_lower or "wake on" in prop_lower:
            if "disabled" in val_lower or val_lower in ("0", "off", "false"):
                disabled_magic = True
                warnings.append(
                    f"Adapter '{entry.get('adapter', '?')}' has '{entry.get('property', '')}' "
                    f"set to '{entry.get('value', '')}'."
                )
            elif "enabled" in val_lower or val_lower in ("1", "on", "true"):
                enabled_magic = True

    if fast_startup is True or disabled_magic:
        ready: Optional[bool] = False
    elif fast_startup is False and (enabled_magic or (not nic_err and nic_settings)):
        ready = True
    elif fast_startup is False and not nic_err:
        ready = True
    else:
        ready = None

    return WolReadinessReport(
        fast_startup_enabled=fast_startup,
        nic_wol_settings=nic_settings,
        warnings=warnings,
        ready=ready,
    )


def disable_fast_startup() -> Tuple[bool, str]:
    """Disable Windows Fast Startup by setting `HiberbootEnabled = 0`."""
    try:
        import winreg
    except ImportError:
        return False, "Windows registry API (winreg) is not available on this platform."
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _POWER_REG_PATH,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "HiberbootEnabled", 0, winreg.REG_DWORD, 0)
        return True, "Fast Startup disabled (HiberbootEnabled=0)."
    except PermissionError:
        return False, "Administrator privileges are required to disable Fast Startup."
    except OSError as exc:
        return False, f"Failed to update HiberbootEnabled: {exc}"


def remote_power_action(
    host: str,
    action: str = "restart",
    method: str = "rpc",
    user: str = "",
) -> Tuple[bool, str]:
    """Trigger a remote restart, shutdown, or sleep via RPC (`shutdown.exe`), SSH, or WinRS."""
    target_host = (host or "").strip()
    if not target_host or not _HOST_RE.match(target_host):
        return False, f"Invalid host name or IP address: {host!r}"

    act = (action or "").strip().lower()
    if act not in ("restart", "shutdown", "sleep"):
        return False, f"Unsupported power action: {action!r}"

    meth = (method or "rpc").strip().lower()
    if meth not in ("rpc", "ssh", "winrs"):
        return False, f"Unsupported remote method: {method!r}"

    clean_user = (user or "").strip()
    if clean_user and not _USER_RE.match(clean_user):
        return False, f"Invalid username: {user!r}"

    if meth == "rpc":
        if act == "sleep":
            return False, "Remote sleep is not supported via RPC shutdown.exe; use SSH or WinRS."
        flag = "/r" if act == "restart" else "/s"
        cmd = [
            "shutdown.exe",
            flag,
            "/t",
            "5",
            "/m",
            f"\\\\{target_host}",
            "/c",
            f"Remote {act} initiated by WinClientTool",
        ]
    elif meth == "ssh":
        ssh_target = f"{clean_user}@{target_host}" if clean_user else target_host
        remote_cmd = {
            "restart": "shutdown /r /t 5",
            "shutdown": "shutdown /s /t 5",
            "sleep": "rundll32.exe powrprof.dll,SetSuspendState 0,1,0",
        }[act]
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            ssh_target,
            remote_cmd,
        ]
    else:  # winrs
        remote_cmd = {
            "restart": "shutdown /r /t 5",
            "shutdown": "shutdown /s /t 5",
            "sleep": "rundll32.exe powrprof.dll,SetSuspendState 0,1,0",
        }[act]
        cmd = ["winrs", f"-r:{target_host}"]
        if clean_user:
            cmd.append(f"-u:{clean_user}")
        cmd.append(remote_cmd)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            creationflags=_CREATE_NO_WINDOW,
            timeout=15,
        )
    except FileNotFoundError:
        return False, f"Required command '{cmd[0]}' was not found on PATH."
    except subprocess.TimeoutExpired:
        return False, f"Remote {act} via {meth.upper()} timed out for {target_host}."
    except OSError as exc:
        return False, f"Failed to execute remote {act}: {exc}"

    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if proc.returncode == 0:
        return True, out or f"Remote {act} sent to {target_host} via {meth.upper()}."
    return False, out or f"Remote {act} failed (exit code {proc.returncode})."
