"""Qt-free Route Simulator, Static Route Management, and Global Network Summary.

Strictly standalone Windows 10/11 client / workgroup scope.
Qt-free, COM-free, and ConstrainedLanguage-safe.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.system_paths import powershell_exe

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000

_ROUTE_ERROR_PHRASES = (
    "route addition failed",
    "route deletion failed",
    "requires elevation",
    "access is denied",
    "element not found",
    "bad destination",
    "bad mask",
    "bad gateway",
    "not found",
    "failed",
)

_PS_SUMMARY_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$cfg = Get-NetIPConfiguration | Where-Object {
    $_.NetAdapter.Status -eq 'Up' -and $_.IPv4Address
} | Sort-Object {
    if ($_.IPv4DefaultGateway) { 0 } else { 1 }
}, {
    $_.NetAdapter.InterfaceIndex
} | Select-Object -First 1

if ($null -eq $cfg) {
    $cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4Address } | Select-Object -First 1
}

if ($null -eq $cfg) {
    [PSCustomObject]@{
        adapter_name = ''
        link_speed = ''
        lan_ipv4 = ''
        default_gateway = ''
        dns_servers = @()
    } | ConvertTo-Json -Compress
    exit 0
}

$dns = @($cfg.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses })
if ($dns.Count -eq 0) {
    $dns = @($cfg.DNSServer | ForEach-Object { $_.ServerAddresses })
}

[PSCustomObject]@{
    adapter_name = [string]$cfg.InterfaceAlias
    link_speed = [string]$cfg.NetAdapter.LinkSpeed
    lan_ipv4 = [string]($cfg.IPv4Address | Select-Object -First 1 -ExpandProperty IPAddress)
    default_gateway = [string]($cfg.IPv4DefaultGateway | Select-Object -First 1 -ExpandProperty NextHop)
    dns_servers = @($dns | Where-Object { $_ })
} | ConvertTo-Json -Depth 3 -Compress
"""


@dataclass(frozen=True)
class RouteEntry:
    """A single IPv4 routing table entry."""
    destination: str
    netmask: str
    gateway: str
    interface_ip: str
    metric: int
    prefix_len: int


# ── 1. Route Print Parser ───────────────────────────────────────────────────

def _is_ipv4(token: str) -> bool:
    try:
        ipaddress.IPv4Address(token)
        return True
    except ValueError:
        return False


def _netmask_to_prefix_len(dest: str, mask: str) -> Optional[int]:
    try:
        net = ipaddress.IPv4Network(f"{dest}/{mask}", strict=False)
        return net.prefixlen
    except ValueError:
        return None


def parse_route_print_ipv4(output: str) -> List[RouteEntry]:
    """Parse the IPv4 Active Routes table from ``route print -4``.

    Handles standard Windows ``route print -4`` output (including ``On-link``
    gateways, multi-word localized gateway labels, and stops before
    ``Persistent Routes:``).
    """
    if not output:
        return []

    lines = output.splitlines()
    has_active_header = any("active routes:" in ln.lower() for ln in lines)

    in_active = not has_active_header
    entries: List[RouteEntry] = []

    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        low = line.lower()

        if "active routes:" in low:
            in_active = True
            continue
        if "persistent routes:" in low:
            break
        if in_active and line.startswith("==="):
            if entries:
                break
            continue
        if not in_active:
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        dest = parts[0]
        mask = parts[1]
        metric_str = parts[-1]
        iface_ip = parts[-2]
        gateway = " ".join(parts[2:-2])

        if not (_is_ipv4(dest) and _is_ipv4(mask) and _is_ipv4(iface_ip)):
            continue
        try:
            metric = int(metric_str)
        except ValueError:
            logger.debug("parse_route_print_ipv4: ValueError ignored", exc_info=True)
            continue

        prefix_len = _netmask_to_prefix_len(dest, mask)
        if prefix_len is None:
            continue

        entries.append(RouteEntry(
            destination=dest,
            netmask=mask,
            gateway=gateway,
            interface_ip=iface_ip,
            metric=metric,
            prefix_len=prefix_len,
        ))

    return entries


# ── 2. Route Decision Simulator ─────────────────────────────────────────────

def simulate_route_decision(
    target_ip: str,
    routes: List[RouteEntry],
) -> Optional[RouteEntry]:
    """Simulate Windows IPv4 route selection for ``target_ip``.

    Uses longest-prefix-match first, with lowest metric as tiebreaker.
    Returns ``None`` if ``target_ip`` is invalid or no route matches.
    """
    if not target_ip or not routes:
        return None
    try:
        addr = ipaddress.IPv4Address(target_ip.strip())
    except ValueError:
        return None

    matches: List[Tuple[int, int, int, RouteEntry]] = []
    for idx, route in enumerate(routes):
        try:
            if route.netmask:
                net = ipaddress.IPv4Network(
                    f"{route.destination}/{route.netmask}", strict=False
                )
            else:
                net = ipaddress.IPv4Network(
                    f"{route.destination}/{route.prefix_len}", strict=False
                )
        except ValueError:
            logger.debug("simulate_route_decision: ValueError ignored", exc_info=True)
            continue

        if addr in net:
            # Longest prefix first (negated), then lowest metric, then original order
            matches.append((-net.prefixlen, route.metric, idx, route))

    if not matches:
        return None
    matches.sort(key=lambda item: (item[0], item[1], item[2]))
    return matches[0][3]


# ── 3. Static Route Add / Delete ────────────────────────────────────────────

def _validate_ipv4(value: str, label: str) -> Optional[str]:
    try:
        ipaddress.IPv4Address(value.strip())
        return None
    except (AttributeError, ValueError):
        return f"Invalid {label} IPv4 address: {value!r}"


def _validate_netmask(mask: str) -> Optional[str]:
    try:
        ipaddress.IPv4Network(f"0.0.0.0/{mask.strip()}", strict=False)
        return None
    except (AttributeError, ValueError):
        return f"Invalid IPv4 netmask: {mask!r}"


def _run_route_cmd(cmd: List[str], timeout: int = 15) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("route command failed: %s", exc)
        return False, f"Failed to execute route.exe: {exc}"

    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    lowered = output.lower()

    if proc.returncode != 0 or any(p in lowered for p in _ROUTE_ERROR_PHRASES):
        return False, output or f"route.exe exited with code {proc.returncode}."
    return True, output or "OK!"


def add_static_route(
    dest: str,
    mask: str,
    gateway: str,
    metric: int = 10,
    persistent: bool = True,
) -> Tuple[bool, str]:
    """Add an IPv4 static route via ``route.exe``."""
    for err in (
        _validate_ipv4(dest, "destination"),
        _validate_netmask(mask),
        _validate_ipv4(gateway, "gateway"),
    ):
        if err:
            return False, err

    try:
        metric_int = int(metric)
    except (TypeError, ValueError):
        return False, f"Invalid metric: {metric!r}"
    if metric_int < 1 or metric_int > 9999:
        return False, f"Metric must be between 1 and 9999, got {metric_int}."

    cmd = ["route"]
    if persistent:
        cmd.append("-p")
    cmd.extend([
        "ADD",
        dest.strip(),
        "MASK",
        mask.strip(),
        gateway.strip(),
        "METRIC",
        str(metric_int),
    ])
    return _run_route_cmd(cmd)


def delete_static_route(dest: str, mask: str = "") -> Tuple[bool, str]:
    """Delete an IPv4 static route via ``route.exe``."""
    err = _validate_ipv4(dest, "destination")
    if err:
        return False, err

    cmd = ["route", "DELETE", dest.strip()]
    if mask and mask.strip():
        m_err = _validate_netmask(mask)
        if m_err:
            return False, m_err
        cmd.extend(["MASK", mask.strip()])
    return _run_route_cmd(cmd)


# ── 4. Global Network Summary (for Hub Status Bar) ─────────────────────────

def parse_link_speed_mbps(raw: Any) -> Optional[float]:
    """Convert a Windows link speed string (e.g. ``'1 Gbps'``, ``'866.7 Mbps'``)
    or raw bits-per-second integer into Mbps."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val <= 0:
            return None
        # Raw NDIS Speed is in bps (e.g., 1_000_000_000)
        return round(val / 1_000_000.0, 2) if val >= 100_000 else round(val, 2)

    text = str(raw).strip()
    if not text:
        return None
    m = re.match(r"^([\d.]+)\s*(gbps|mbps|kbps|bps)?$", text, re.IGNORECASE)
    if not m:
        return None
    value = float(m.group(1))
    unit = (m.group(2) or "").lower()
    if unit == "gbps":
        return round(value * 1000.0, 2)
    if unit == "mbps":
        return round(value, 2)
    if unit == "kbps":
        return round(value / 1000.0, 4)
    if unit == "bps":
        return round(value / 1_000_000.0, 4)
    return round(value / 1_000_000.0, 2) if value >= 100_000 else round(value, 2)


def _read_proxy_enabled() -> bool:
    """Read Windows per-user WinINET ProxyEnable directly from the registry."""
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "ProxyEnable")
            return bool(int(val))
    except OSError:
        return False
    except (ValueError, TypeError):
        return False


def get_global_network_summary(timeout: int = 10) -> Dict[str, Any]:
    """Fast single-shot summary of active adapter, link speed, LAN IPv4,
    default gateway, DNS servers, and system proxy flag.

    Safe under PowerShell ConstrainedLanguage mode (CIM/NetTCPIP cmdlets only).
    """
    summary: Dict[str, Any] = {
        "adapter_name": "",
        "link_speed_mbps": None,
        "lan_ipv4": "",
        "default_gateway": "",
        "dns_servers": [],
        "proxy_enabled": _read_proxy_enabled(),
    }

    try:
        proc = subprocess.run(
            [
                powershell_exe(),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _PS_SUMMARY_SCRIPT,
            ],
            capture_output=True,
            text=True,
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("get_global_network_summary PowerShell call failed: %s", exc)
        return summary

    if proc.returncode != 0 or not (proc.stdout or "").strip():
        logger.warning(
            "get_global_network_summary rc=%s stderr=%s",
            proc.returncode,
            (proc.stderr or "").strip()[:200],
        )
        return summary

    try:
        data = json.loads(proc.stdout.strip())
    except ValueError as exc:
        logger.warning("get_global_network_summary JSON parse failed: %s", exc)
        return summary

    if not isinstance(data, dict):
        return summary

    dns_raw = data.get("dns_servers")
    if isinstance(dns_raw, str):
        dns_list = [dns_raw] if dns_raw.strip() else []
    elif isinstance(dns_raw, list):
        dns_list = [str(x).strip() for x in dns_raw if x and str(x).strip()]
    else:
        dns_list = []

    summary["adapter_name"] = str(data.get("adapter_name") or "").strip()
    summary["link_speed_mbps"] = parse_link_speed_mbps(data.get("link_speed"))
    summary["lan_ipv4"] = str(data.get("lan_ipv4") or "").strip()
    summary["default_gateway"] = str(data.get("default_gateway") or "").strip()
    summary["dns_servers"] = dns_list
    return summary
