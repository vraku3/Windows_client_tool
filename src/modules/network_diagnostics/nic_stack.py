"""NIC Tuning, TCP/IP Stack, Native pktmon Capture, Proxy & TLS Inspector, and CIDR Calculator.

Qt-free engine for WinClientTool (strictly standalone Windows 10/11 client / workgroup scope).
ZERO PyQt6 imports. All PowerShell calls are ConstrainedLanguage-safe.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import psutil

from core.run import run as _run_cmd, run_ps as _run_ps, timed_out
from core.windows_utils import ps_quote

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_REFUSED_RE = re.compile(
    r"requires elevation|access is denied|administrator|run as|requested operation requires elevation|"
    r"pssecurityexception|constrainedlanguage|not authorized|permission denied",
    re.IGNORECASE,
)

_TCP_ALLOWED_VALUES: Dict[str, set] = {
    "autotuninglevel": {"disabled", "highlyrestricted", "restricted", "normal", "experimental"},
    "ecncapability": {"disabled", "enabled", "default"},
    "rsc": {"disabled", "enabled", "default"},
    "timestamps": {"disabled", "enabled", "default"},
}

_VIRTUAL_ADAPTER_KEYWORDS = (
    "vethernet",
    "wsl",
    "docker",
    "vmware",
    "virtualbox",
    "hyper-v",
    "vboxnet",
)

_INTERNET_SETTINGS_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

# ---------------------------------------------------------------------------
# NIC Advanced Property Presets
# ---------------------------------------------------------------------------
NIC_PRESETS: Dict[str, Dict[str, Any]] = {
    "Low-Latency Gaming": {
        "description": "Minimizes packet batching and power-saving wake latency for competitive gaming.",
        "settings": [
            {"keyword": "*InterruptModeration", "label": "Interrupt Moderation", "value": "0", "display": "Disabled"},
            {"keyword": "*EEE", "label": "Energy-Efficient Ethernet (EEE)", "value": "0", "display": "Disabled"},
            {"keyword": "*FlowControl", "label": "Flow Control", "value": "0", "display": "Disabled"},
            {"keyword": "*RSS", "label": "Receive Side Scaling (RSS)", "value": "1", "display": "Enabled"},
            {"keyword": "*LsoV2IPv4", "label": "Large Send Offload v2 (IPv4)", "value": "0", "display": "Disabled"},
            {"keyword": "*LsoV2IPv6", "label": "Large Send Offload v2 (IPv6)", "value": "0", "display": "Disabled"},
        ],
    },
    "Max Throughput": {
        "description": "Maximizes bulk LAN/WAN transfer rates using hardware offloads and RSS.",
        "settings": [
            {"keyword": "*InterruptModeration", "label": "Interrupt Moderation", "value": "1", "display": "Enabled"},
            {"keyword": "*RSS", "label": "Receive Side Scaling (RSS)", "value": "1", "display": "Enabled"},
            {"keyword": "*LsoV2IPv4", "label": "Large Send Offload v2 (IPv4)", "value": "1", "display": "Enabled"},
            {"keyword": "*LsoV2IPv6", "label": "Large Send Offload v2 (IPv6)", "value": "1", "display": "Enabled"},
            {"keyword": "*TCPChecksumOffloadIPv4", "label": "TCP Checksum Offload (IPv4)", "value": "3", "display": "Rx & Tx Enabled"},
            {"keyword": "*UDPChecksumOffloadIPv4", "label": "UDP Checksum Offload (IPv4)", "value": "3", "display": "Rx & Tx Enabled"},
        ],
    },
    "Windows Default": {
        "description": "Balanced Windows out-of-the-box adapter settings for stability and power efficiency.",
        "settings": [
            {"keyword": "*InterruptModeration", "label": "Interrupt Moderation", "value": "1", "display": "Enabled"},
            {"keyword": "*EEE", "label": "Energy-Efficient Ethernet (EEE)", "value": "1", "display": "Enabled"},
            {"keyword": "*FlowControl", "label": "Flow Control", "value": "3", "display": "Rx & Tx Enabled"},
            {"keyword": "*RSS", "label": "Receive Side Scaling (RSS)", "value": "1", "display": "Enabled"},
            {"keyword": "*LsoV2IPv4", "label": "Large Send Offload v2 (IPv4)", "value": "1", "display": "Enabled"},
            {"keyword": "*LsoV2IPv6", "label": "Large Send Offload v2 (IPv6)", "value": "1", "display": "Enabled"},
        ],
    },
}


def _looks_refused(text: str) -> bool:
    return bool(_REFUSED_RE.search(text or ""))


def _first_line(text: str, fallback: str = "Unknown error") -> str:
    for line in (text or "").splitlines():
        s = line.strip()
        if s:
            return s
    return fallback


# ---------------------------------------------------------------------------
# 1. NIC Statistics & Cable Degradation Detection
# ---------------------------------------------------------------------------
def list_nic_stats() -> List[dict]:
    """Return per-NIC link stats, error/drop counters, and 100 Mbps cable warning."""
    try:
        stats_map = psutil.net_if_stats() or {}
    except Exception as exc:
        logger.warning("list_nic_stats: net_if_stats failed: %s", exc)
        return []

    try:
        io_map = psutil.net_io_counters(pernic=True) or {}
    except Exception as exc:
        logger.warning("list_nic_stats: net_io_counters failed: %s", exc)
        io_map = {}

    rows: List[dict] = []
    for name, st in stats_map.items():
        io = io_map.get(name)
        isup = bool(getattr(st, "isup", False))
        speed_mbps = int(getattr(st, "speed", 0) or 0)
        mtu = int(getattr(st, "mtu", 0) or 0)
        rows.append({
            "name": name,
            "isup": isup,
            "speed_mbps": speed_mbps,
            "mtu": mtu,
            "errin": int(getattr(io, "errin", 0) or 0) if io else 0,
            "errout": int(getattr(io, "errout", 0) or 0) if io else 0,
            "dropin": int(getattr(io, "dropin", 0) or 0) if io else 0,
            "dropout": int(getattr(io, "dropout", 0) or 0) if io else 0,
            "bytes_sent": int(getattr(io, "bytes_sent", 0) or 0) if io else 0,
            "bytes_recv": int(getattr(io, "bytes_recv", 0) or 0) if io else 0,
            "cable_degraded_warning": bool(isup and speed_mbps == 100),
        })

    rows.sort(key=lambda r: (not r["isup"], r["name"].lower()))
    return rows


# ---------------------------------------------------------------------------
# 2. TCP/IP Global Stack Parameters
# ---------------------------------------------------------------------------
def parse_tcp_global_output(text: str) -> Dict[str, str]:
    """Parse `netsh int tcp show global` stdout into a key -> value dict."""
    params: Dict[str, str] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        if line.startswith("-") or line.lower().startswith("querying active state"):
            continue
        key, _, val = line.partition(":")
        k = key.strip()
        v = val.strip()
        if k and v:
            params[k] = v
    return params


def get_tcp_global_params() -> Tuple[bool, Dict[str, str], str]:
    """Read Windows TCP global parameters via `netsh int tcp show global`."""
    try:
        res = _run_cmd(["netsh", "int", "tcp", "show", "global"], timeout=20.0)
    except OSError as exc:
        return False, {}, f"Could not execute netsh: {exc}"

    if timed_out(res):
        return False, {}, "netsh int tcp show global timed out."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, {}, f"Access refused: {_first_line(combined)}"
    if res.returncode != 0:
        return False, {}, f"netsh failed (exit {res.returncode}): {_first_line(combined)}"

    params = parse_tcp_global_output(res.stdout or "")
    if not params:
        return False, {}, "No TCP global parameters were returned by netsh."
    return True, params, ""


def set_tcp_global_param(key: str, value: str) -> Tuple[bool, str]:
    """Set a supported Windows TCP global parameter via `netsh int tcp set global`."""
    norm_key = (key or "").strip().lower()
    norm_val = (value or "").strip().lower()
    if norm_key not in _TCP_ALLOWED_VALUES:
        allowed = ", ".join(sorted(_TCP_ALLOWED_VALUES.keys()))
        return False, f"Unsupported TCP parameter '{key}'. Supported: {allowed}."
    if norm_val not in _TCP_ALLOWED_VALUES[norm_key]:
        allowed_v = ", ".join(sorted(_TCP_ALLOWED_VALUES[norm_key]))
        return False, f"Invalid value '{value}' for {norm_key}. Allowed: {allowed_v}."

    try:
        res = _run_cmd(
            ["netsh", "int", "tcp", "set", "global", f"{norm_key}={norm_val}"],
            timeout=20.0,
        )
    except OSError as exc:
        return False, f"Could not execute netsh: {exc}"

    if timed_out(res):
        return False, "netsh int tcp set global timed out."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, f"Administrator privileges required: {_first_line(combined)}"
    if res.returncode != 0:
        return False, f"Failed to set {norm_key}={norm_val}: {_first_line(combined)}"
    return True, f"Set TCP global {norm_key} = {norm_val}."


# ---------------------------------------------------------------------------
# 3. NIC Advanced Properties & Presets
# ---------------------------------------------------------------------------
def get_nic_advanced_properties(adapter_name: str) -> Tuple[bool, List[dict], str]:
    """Query NIC advanced properties using ConstrainedLanguage-safe PowerShell."""
    name = (adapter_name or "").strip()
    if not name:
        return False, [], "Adapter name is required."

    script = (
        f"Get-NetAdapterAdvancedProperty -Name '{ps_quote(name)}' -ErrorAction Stop "
        "| Select-Object DisplayName,DisplayValue,RegistryKeyword "
        "| ConvertTo-Json -Compress"
    )
    try:
        res = _run_ps(script, timeout=30.0)
    except OSError as exc:
        return False, [], f"Could not execute PowerShell: {exc}"

    if timed_out(res):
        return False, [], "PowerShell timed out while querying NIC advanced properties."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, [], f"Access refused: {_first_line(combined)}"
    if res.returncode != 0:
        return False, [], f"Failed to query advanced properties for '{name}': {_first_line(combined)}"

    raw = (res.stdout or "").strip()
    if not raw:
        return True, [], ""

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return False, [], f"Invalid JSON from Get-NetAdapterAdvancedProperty: {exc}"

    if isinstance(parsed, dict):
        items = [parsed]
    elif isinstance(parsed, list):
        items = [x for x in parsed if isinstance(x, dict)]
    else:
        items = []

    props: List[dict] = []
    for item in items:
        props.append({
            "DisplayName": str(item.get("DisplayName") or ""),
            "DisplayValue": str(item.get("DisplayValue") or ""),
            "RegistryKeyword": str(item.get("RegistryKeyword") or ""),
        })
    props.sort(key=lambda p: p["DisplayName"].lower())
    return True, props, ""


def preview_nic_preset(preset_name: str) -> List[str]:
    """Return human-readable preview lines for a named NIC preset."""
    preset = NIC_PRESETS.get(preset_name)
    if not preset:
        return []
    lines = [f"Preset: {preset_name} — {preset['description']}"]
    for s in preset["settings"]:
        lines.append(f"• {s['label']} ({s['keyword']}) -> {s['display']}")
    return lines


def apply_nic_preset(adapter_name: str, preset_name: str) -> Tuple[bool, str]:
    """Apply a NIC preset's supported keywords to an adapter (ConstrainedLanguage-safe)."""
    name = (adapter_name or "").strip()
    if not name:
        return False, "Adapter name is required."
    preset = NIC_PRESETS.get(preset_name)
    if not preset:
        return False, f"Unknown NIC preset '{preset_name}'."

    q_name = ps_quote(name)
    applied = 0
    skipped = 0
    errors: List[str] = []

    for s in preset["settings"]:
        kw = ps_quote(s["keyword"])
        val = ps_quote(s["value"])
        script = (
            f"if (Get-NetAdapterAdvancedProperty -Name '{q_name}' -RegistryKeyword '{kw}' -ErrorAction SilentlyContinue) {{ "
            f"Set-NetAdapterAdvancedProperty -Name '{q_name}' -RegistryKeyword '{kw}' -RegistryValue '{val}' -NoRestart -ErrorAction Stop; "
            f"Write-Output 'APPLIED' }} else {{ Write-Output 'SKIPPED' }}"
        )
        try:
            res = _run_ps(script, timeout=25.0)
        except OSError as exc:
            return False, f"Could not execute PowerShell: {exc}"

        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        if _looks_refused(combined):
            return False, f"Administrator privileges required: {_first_line(combined)}"
        if res.returncode != 0:
            errors.append(f"{s['label']}: {_first_line(combined)}")
        elif "APPLIED" in (res.stdout or ""):
            applied += 1
        else:
            skipped += 1

    if applied == 0 and errors:
        return False, f"Failed to apply '{preset_name}': {'; '.join(errors[:3])}"
    summary = f"Preset '{preset_name}' on '{name}': {applied} applied, {skipped} not supported by adapter."
    if errors:
        summary += f" Errors: {'; '.join(errors[:2])}"
    return True, summary


# ---------------------------------------------------------------------------
# 4. Network Profile, Interface Metric, ARP Flush, DHCP Renew
# ---------------------------------------------------------------------------
def set_network_profile(adapter_name: str, category: str) -> Tuple[bool, str]:
    """Set adapter network profile category to Private or Public."""
    name = (adapter_name or "").strip()
    if not name:
        return False, "Adapter name is required."
    cat_norm = (category or "").strip().lower()
    if cat_norm == "private":
        cat = "Private"
    elif cat_norm == "public":
        cat = "Public"
    else:
        return False, f"Invalid profile category '{category}'. Use Private or Public."

    script = (
        f"Set-NetConnectionProfile -InterfaceAlias '{ps_quote(name)}' "
        f"-NetworkCategory {cat} -ErrorAction Stop"
    )
    try:
        res = _run_ps(script, timeout=25.0)
    except OSError as exc:
        return False, f"Could not execute PowerShell: {exc}"

    if timed_out(res):
        return False, "Set-NetConnectionProfile timed out."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, f"Administrator privileges required: {_first_line(combined)}"
    if res.returncode != 0:
        return False, f"Failed to set profile on '{name}': {_first_line(combined)}"
    return True, f"Network profile for '{name}' set to {cat}."


def set_interface_metric(adapter_name: str, metric: int) -> Tuple[bool, str]:
    """Set IPv4 interface metric via `netsh interface ipv4 set interface`."""
    name = (adapter_name or "").strip()
    if not name:
        return False, "Adapter name is required."
    try:
        m = int(metric)
    except (TypeError, ValueError):
        return False, f"Invalid metric value '{metric}'."
    if not (1 <= m <= 9999):
        return False, "Interface metric must be between 1 and 9999."

    try:
        res = _run_cmd(
            ["netsh", "interface", "ipv4", "set", "interface", name, f"metric={m}"],
            timeout=20.0,
        )
    except OSError as exc:
        return False, f"Could not execute netsh: {exc}"

    if timed_out(res):
        return False, "netsh interface ipv4 set interface timed out."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, f"Administrator privileges required: {_first_line(combined)}"
    if res.returncode != 0:
        return False, f"Failed to set metric on '{name}': {_first_line(combined)}"
    return True, f"IPv4 metric for '{name}' set to {m}."


def flush_arp_cache() -> Tuple[bool, str]:
    """Clear the local IPv4 ARP cache via `netsh interface ip delete arpcache`."""
    try:
        res = _run_cmd(["netsh", "interface", "ip", "delete", "arpcache"], timeout=20.0)
    except OSError as exc:
        return False, f"Could not execute netsh: {exc}"

    if timed_out(res):
        return False, "ARP cache flush timed out."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, f"Administrator privileges required: {_first_line(combined)}"
    if res.returncode != 0:
        return False, f"Failed to flush ARP cache: {_first_line(combined)}"
    return True, "ARP cache flushed."


def dhcp_renew() -> Tuple[bool, str]:
    """Renew DHCP leases via `ipconfig /renew`."""
    try:
        res = _run_cmd(["ipconfig", "/renew"], timeout=45.0)
    except OSError as exc:
        return False, f"Could not execute ipconfig: {exc}"

    if timed_out(res):
        return False, "DHCP renew timed out."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, f"Administrator privileges required: {_first_line(combined)}"
    if res.returncode != 0:
        return False, f"DHCP renew failed: {_first_line(combined)}"
    return True, "DHCP leases renewed."


# ---------------------------------------------------------------------------
# 5. Native `pktmon` Packet Capture & Drop Analyzer
# ---------------------------------------------------------------------------
def pktmon_start_capture(
    port_filter: Optional[int] = None,
    ip_filter: str = "",
    etl_path: str = "",
) -> Tuple[bool, str]:
    """Configure optional pktmon filter and start native Windows packet capture."""
    target_etl = (etl_path or "").strip() or os.path.join(
        tempfile.gettempdir(), "WinClientTool_PktMon.etl"
    )

    if port_filter is not None:
        try:
            port_val = int(port_filter)
        except (TypeError, ValueError):
            return False, f"Invalid port filter '{port_filter}'."
        if not (1 <= port_val <= 65535):
            return False, "Port filter must be between 1 and 65535."
    else:
        port_val = None

    ip_val = (ip_filter or "").strip()
    if ip_val:
        try:
            ipaddress.ip_network(ip_val, strict=False)
        except ValueError:
            return False, f"Invalid IP/CIDR filter '{ip_val}'."

    try:
        # Clear any pre-existing pktmon filters first
        rem = _run_cmd(["pktmon", "filter", "remove"], timeout=15.0)
        rem_combined = (rem.stdout or "") + "\n" + (rem.stderr or "")
        if _looks_refused(rem_combined):
            return False, f"Administrator privileges required for pktmon: {_first_line(rem_combined)}"

        # Add optional filter
        if port_val is not None or ip_val:
            fcmd = ["pktmon", "filter", "add", "WinClientToolFilter"]
            if ip_val:
                fcmd.extend(["-i", ip_val])
            if port_val is not None:
                fcmd.extend(["-p", str(port_val)])
            fres = _run_cmd(fcmd, timeout=15.0)
            fcombined = (fres.stdout or "") + "\n" + (fres.stderr or "")
            if _looks_refused(fcombined):
                return False, f"Administrator privileges required for pktmon: {_first_line(fcombined)}"
            if fres.returncode != 0:
                return False, f"pktmon filter add failed: {_first_line(fcombined)}"

        # Start capture
        scmd = ["pktmon", "start", "--capture", "--pkt-size", "128", "--file-name", target_etl]
        sres = _run_cmd(scmd, timeout=20.0)
    except OSError as exc:
        return False, f"Could not execute pktmon: {exc}"

    if timed_out(sres):
        return False, "pktmon start timed out."

    scombined = (sres.stdout or "") + "\n" + (sres.stderr or "")
    if _looks_refused(scombined):
        return False, f"Administrator privileges required for pktmon: {_first_line(scombined)}"
    if sres.returncode != 0:
        return False, f"pktmon start failed: {_first_line(scombined)}"

    filter_note = []
    if ip_val:
        filter_note.append(f"IP={ip_val}")
    if port_val is not None:
        filter_note.append(f"Port={port_val}")
    suffix = f" (filter: {', '.join(filter_note)})" if filter_note else " (no filter)"
    return True, f"pktmon capture started -> {target_etl}{suffix}"


def pktmon_stop_and_convert(etl_path: str, pcapng_path: str = "") -> Tuple[bool, str]:
    """Stop pktmon capture and optionally convert the ETL trace to pcapng."""
    try:
        res = _run_cmd(["pktmon", "stop"], timeout=20.0)
    except OSError as exc:
        return False, f"Could not execute pktmon: {exc}"

    if timed_out(res):
        return False, "pktmon stop timed out."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, f"Administrator privileges required for pktmon: {_first_line(combined)}"
    if res.returncode != 0:
        return False, f"pktmon stop failed: {_first_line(combined)}"

    out_pcap = (pcapng_path or "").strip()
    in_etl = (etl_path or "").strip()
    if out_pcap:
        if not in_etl:
            return False, "pktmon stopped, but ETL path is required for pcapng conversion."
        try:
            cres = _run_cmd(["pktmon", "etl2pcap", in_etl, "--out", out_pcap], timeout=60.0)
        except OSError as exc:
            return False, f"pktmon stopped, but etl2pcap failed to launch: {exc}"

        if timed_out(cres):
            return False, "pktmon stopped, but etl2pcap conversion timed out."

        ccombined = (cres.stdout or "") + "\n" + (cres.stderr or "")
        if cres.returncode != 0:
            return False, f"pktmon stopped, but etl2pcap failed: {_first_line(ccombined)}"
        return True, f"pktmon stopped and converted to {out_pcap}."

    return True, f"pktmon capture stopped. Trace saved at {in_etl or '(default)'}."


def pktmon_drop_counters() -> Tuple[bool, str]:
    """Read live packet drop counters via `pktmon counters --drop-only`."""
    try:
        res = _run_cmd(["pktmon", "counters", "--drop-only"], timeout=20.0)
    except OSError as exc:
        return False, f"Could not execute pktmon: {exc}"

    if timed_out(res):
        return False, "pktmon counters timed out."

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if _looks_refused(combined):
        return False, f"Administrator privileges required for pktmon: {_first_line(combined)}"
    if res.returncode != 0:
        return False, f"pktmon counters failed: {_first_line(combined)}"
    output = (res.stdout or "").strip()
    return True, output or "No packet drops reported."


# ---------------------------------------------------------------------------
# 6. Unified Proxy Inspector (WinINET + WinHTTP + Environment)
# ---------------------------------------------------------------------------
def _parse_winhttp_proxy(text: str) -> dict:
    raw = (text or "").strip()
    direct = "direct access (no proxy server)" in raw.lower()
    proxy_server = ""
    bypass_list = ""
    for line in raw.splitlines():
        s = line.strip()
        low = s.lower()
        if low.startswith("proxy server(s)"):
            _, _, val = s.partition(":")
            proxy_server = val.strip()
        elif low.startswith("bypass list"):
            _, _, val = s.partition(":")
            bypass_list = val.strip()
    return {
        "direct": direct,
        "proxy_server": proxy_server,
        "bypass_list": bypass_list,
        "raw": raw,
    }


def get_unified_proxy_state() -> dict:
    """Inspect WinINET registry, WinHTTP netsh proxy, and HTTP(S)_PROXY env vars."""
    wininet = {
        "proxy_enable": False,
        "proxy_server": "",
        "auto_config_url": "",
        "proxy_override": "",
        "error": "",
    }
    if winreg is not None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_SUBKEY) as key:
                try:
                    val, _ = winreg.QueryValueEx(key, "ProxyEnable")
                    wininet["proxy_enable"] = bool(int(val))
                except FileNotFoundError:
                    logger.debug("get_unified_proxy_state: FileNotFoundError ignored", exc_info=True)
                for reg_name, field in (
                    ("ProxyServer", "proxy_server"),
                    ("AutoConfigURL", "auto_config_url"),
                    ("ProxyOverride", "proxy_override"),
                ):
                    try:
                        val, _ = winreg.QueryValueEx(key, reg_name)
                        wininet[field] = str(val or "")
                    except FileNotFoundError:
                        logger.debug("get_unified_proxy_state: FileNotFoundError ignored", exc_info=True)
        except OSError as exc:
            wininet["error"] = str(exc)

    winhttp = {"direct": True, "proxy_server": "", "bypass_list": "", "raw": "", "error": ""}
    try:
        res = _run_cmd(["netsh", "winhttp", "show", "proxy"], timeout=15.0)
        if res.returncode == 0:
            parsed = _parse_winhttp_proxy(res.stdout or "")
            winhttp.update(parsed)
        else:
            winhttp["error"] = _first_line((res.stdout or "") + "\n" + (res.stderr or ""))
    except OSError as exc:
        winhttp["error"] = str(exc)

    env_state = {
        "HTTP_PROXY": os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or "",
        "HTTPS_PROXY": os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or "",
        "ALL_PROXY": os.environ.get("ALL_PROXY") or os.environ.get("all_proxy") or "",
        "NO_PROXY": os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "",
    }

    any_active = bool(
        wininet["proxy_enable"]
        or wininet["auto_config_url"]
        or (not winhttp["direct"] and winhttp["proxy_server"])
        or env_state["HTTP_PROXY"]
        or env_state["HTTPS_PROXY"]
        or env_state["ALL_PROXY"]
    )
    return {
        "wininet": wininet,
        "winhttp": winhttp,
        "env": env_state,
        "any_active": any_active,
    }


def clear_all_proxies() -> Tuple[bool, str]:
    """Clear WinINET user proxy, reset WinHTTP proxy, and unset process proxy env vars."""
    notes: List[str] = []
    errors: List[str] = []

    if winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                _INTERNET_SETTINGS_SUBKEY,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                for reg_name in ("ProxyServer", "AutoConfigURL"):
                    try:
                        winreg.DeleteValue(key, reg_name)
                    except FileNotFoundError:
                        logger.debug("clear_all_proxies: FileNotFoundError ignored", exc_info=True)
            notes.append("WinINET proxy disabled")
        except OSError as exc:
            errors.append(f"WinINET: {exc}")

    try:
        res = _run_cmd(["netsh", "winhttp", "reset", "proxy"], timeout=15.0)
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        if _looks_refused(combined):
            errors.append("WinHTTP: Administrator privileges required")
        elif res.returncode != 0:
            errors.append(f"WinHTTP: {_first_line(combined)}")
        else:
            notes.append("WinHTTP proxy reset to direct")
    except OSError as exc:
        errors.append(f"WinHTTP: {exc}")

    cleared_env = []
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        if var in os.environ:
            os.environ.pop(var, None)
            cleared_env.append(var)
    if cleared_env:
        notes.append(f"Cleared env: {', '.join(cleared_env)}")

    if errors:
        prefix = ("; ".join(notes) + ". ") if notes else ""
        return False, prefix + "Errors: " + "; ".join(errors)
    return True, ("; ".join(notes) + ".") if notes else "All proxy layers already clear."


# ---------------------------------------------------------------------------
# 7. WSL2 / Hyper-V Virtual Subnet Conflict Detector
# ---------------------------------------------------------------------------
def _is_virtual_adapter_name(name: str) -> bool:
    low = (name or "").lower()
    return any(kw in low for kw in _VIRTUAL_ADAPTER_KEYWORDS)


def find_subnet_conflicts_from_addrs(if_addrs: Dict[str, list]) -> List[dict]:
    """Detect overlapping IPv4 subnets between virtual (WSL2/Hyper-V/Docker/VM) and physical NICs."""
    virtual_nets: List[Tuple[str, str, ipaddress.IPv4Network]] = []
    physical_nets: List[Tuple[str, str, ipaddress.IPv4Network]] = []

    for nic_name, addrs in (if_addrs or {}).items():
        for snic in addrs or []:
            if getattr(snic, "family", None) != socket.AF_INET:
                continue
            addr = getattr(snic, "address", "") or ""
            mask = getattr(snic, "netmask", "") or ""
            if not addr or not mask:
                continue
            try:
                ip_obj = ipaddress.IPv4Address(addr)
                if ip_obj.is_loopback or ip_obj.is_link_local:
                    continue
                net = ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
            except ValueError:
                logger.debug("find_subnet_conflicts_from_addrs: ValueError ignored", exc_info=True)
                continue

            entry = (nic_name, addr, net)
            if _is_virtual_adapter_name(nic_name):
                virtual_nets.append(entry)
            else:
                physical_nets.append(entry)

    conflicts: List[dict] = []
    for v_name, v_ip, v_net in virtual_nets:
        for p_name, p_ip, p_net in physical_nets:
            if v_net.overlaps(p_net):
                conflicts.append({
                    "virtual_adapter": v_name,
                    "virtual_ip": v_ip,
                    "virtual_network": str(v_net),
                    "physical_adapter": p_name,
                    "physical_ip": p_ip,
                    "physical_network": str(p_net),
                    "severity": "error",
                    "recommendation": (
                        f"Virtual adapter '{v_name}' ({v_net}) overlaps physical adapter "
                        f"'{p_name}' ({p_net}). Change the virtual switch / Docker / WSL2 "
                        "address pool or adjust your local router subnet."
                    ),
                })
    return conflicts


def detect_virtual_subnet_conflicts() -> List[dict]:
    """Inspect active adapters via psutil and report virtual/physical IPv4 subnet overlaps."""
    try:
        if_addrs = psutil.net_if_addrs() or {}
    except Exception as exc:
        logger.warning("detect_virtual_subnet_conflicts failed: %s", exc)
        return []
    return find_subnet_conflicts_from_addrs(if_addrs)


# ---------------------------------------------------------------------------
# 8. TLS Certificate Inspector
# ---------------------------------------------------------------------------
def _flatten_x509_name(tuples_list: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for rdn in tuples_list or ():
        for pair in rdn:
            if isinstance(pair, (tuple, list)) and len(pair) == 2:
                out[str(pair[0])] = str(pair[1])
    return out


def _parse_cert_time(raw: str) -> Optional[datetime]:
    if not raw:
        return None
    try:
        ts = ssl.cert_time_to_seconds(raw)
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    except Exception:
        logger.warning("_parse_cert_time: falling back after an error", exc_info=True)
        return None


def inspect_tls_cert(host: str, port: int = 443, timeout: float = 4.0) -> Tuple[bool, dict, str]:
    """Connect over TLS to host:port and return certificate & handshake metadata."""
    clean_host = (host or "").strip()
    if "://" in clean_host:
        clean_host = clean_host.split("://", 1)[1]
    clean_host = clean_host.split("/", 1)[0].strip()
    if ":" in clean_host and not clean_host.startswith("["):
        parts = clean_host.rsplit(":", 1)
        if parts[1].isdigit():
            clean_host = parts[0]
            port = int(parts[1])
    if not clean_host:
        return False, {}, "Hostname is required."

    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return False, {}, f"Invalid port '{port}'."
    if not (1 <= port_num <= 65535):
        return False, {}, "Port must be between 1 and 65535."

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean_host, port_num), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert() or {}
                protocol = ssock.version() or ""
                cipher_tuple = ssock.cipher() or ("", "", 0)
    except ssl.SSLCertVerificationError as exc:
        return False, {}, f"TLS certificate verification failed: {exc.verify_message or exc}"
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        return False, {}, f"TLS connection to {clean_host}:{port_num} failed: {exc}"

    subject = _flatten_x509_name(cert.get("subject"))
    issuer = _flatten_x509_name(cert.get("issuer"))
    not_before = str(cert.get("notBefore") or "")
    not_after = str(cert.get("notAfter") or "")

    expiry_dt = _parse_cert_time(not_after)
    days_left: Optional[int] = None
    if expiry_dt is not None:
        delta = expiry_dt - datetime.now(timezone.utc)
        days_left = int(delta.total_seconds() // 86400)

    sans = [
        str(val)
        for kind, val in (cert.get("subjectAltName") or ())
        if kind == "DNS"
    ]

    info = {
        "host": clean_host,
        "port": port_num,
        "subject": subject,
        "issuer": issuer,
        "common_name": subject.get("commonName", ""),
        "issuer_org": issuer.get("organizationName") or issuer.get("commonName", ""),
        "notBefore": not_before,
        "notAfter": not_after,
        "days_left": days_left,
        "protocol": protocol,
        "cipher": cipher_tuple[0] if len(cipher_tuple) > 0 else "",
        "cipher_bits": cipher_tuple[2] if len(cipher_tuple) > 2 else 0,
        "san": sans,
    }
    return True, info, ""


# ---------------------------------------------------------------------------
# 9. Subnet / CIDR Calculator
# ---------------------------------------------------------------------------
def _ipv4_class(net: ipaddress.IPv4Network) -> str:
    first_octet = int(str(net.network_address).split(".")[0])
    if first_octet < 128:
        return "Class A"
    if first_octet < 192:
        return "Class B"
    if first_octet < 224:
        return "Class C"
    if first_octet < 240:
        return "Class D (Multicast)"
    return "Class E (Reserved)"


def calculate_subnet(cidr: str) -> Tuple[bool, dict, str]:
    """Calculate network, broadcast, mask, wildcard, host range, and scope for a CIDR block."""
    raw = (cidr or "").strip()
    if not raw:
        return False, {}, "CIDR notation is required (e.g. 192.168.1.0/24)."

    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        return False, {}, f"Invalid CIDR '{raw}': {exc}"

    if isinstance(net, ipaddress.IPv4Network):
        ip_class = _ipv4_class(net)
        if net.prefixlen == 32:
            first_host = str(net.network_address)
            last_host = str(net.network_address)
            usable_hosts = 1
        elif net.prefixlen == 31:
            first_host = str(net.network_address)
            last_host = str(net.broadcast_address)
            usable_hosts = 2
        else:
            first_host = str(net.network_address + 1)
            last_host = str(net.broadcast_address - 1)
            usable_hosts = max(0, net.num_addresses - 2)
    else:
        ip_class = "IPv6"
        first_host = str(net.network_address)
        last_host = str(net.broadcast_address)
        usable_hosts = net.num_addresses

    scope_parts = [ip_class]
    if net.is_loopback:
        scope_parts.append("Loopback")
    elif net.is_link_local:
        scope_parts.append("Link-Local")
    elif net.is_private:
        scope_parts.append("Private")
    else:
        scope_parts.append("Public")

    return True, {
        "cidr": str(net),
        "version": net.version,
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "wildcard": str(net.hostmask),
        "prefix_len": net.prefixlen,
        "total_addresses": net.num_addresses,
        "first_host": first_host,
        "last_host": last_host,
        "usable_hosts": usable_hosts,
        "is_private": bool(net.is_private),
        "ip_class": ip_class,
        "scope": " / ".join(scope_parts),
    }, ""
