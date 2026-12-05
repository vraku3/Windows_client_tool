"""Qt-free LAN Discovery engine: subnet detection, ARP/OUI lookup, ping metrics, port probe, diff & export.

Strictly standalone Windows 10/11 client / workgroup scope.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import re
import socket
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import psutil

logger = logging.getLogger(__name__)

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Curated OUI prefix table (uppercase XX:XX:XX -> vendor) for common home, gaming, and LAN devices.
OUI_VENDORS: Dict[str, str] = {
    # ASUS
    "00:11:2F": "ASUS",
    "04:D4:C4": "ASUS",
    "10:7B:44": "ASUS",
    "1C:87:2C": "ASUS",
    "2C:FD:A1": "ASUS",
    "38:D5:47": "ASUS",
    "50:46:5D": "ASUS",
    "AC:9E:17": "ASUS",
    "F0:2F:74": "ASUS",
    # Intel
    "00:1B:21": "Intel",
    "3C:A9:F4": "Intel",
    "48:51:B7": "Intel",
    "68:05:CA": "Intel",
    "80:86:F2": "Intel",
    "A4:4C:C8": "Intel",
    "B4:2E:99": "Intel",
    "D8:F2:CA": "Intel",
    # Realtek
    "00:E0:4C": "Realtek",
    "52:54:00": "Proxmox / QEMU",
    "80:FA:5B": "Realtek",
    # Apple
    "00:1C:B3": "Apple",
    "14:7D:DA": "Apple",
    "28:CF:E9": "Apple",
    "3C:15:C2": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    # Synology
    "00:11:32": "Synology",
    "90:09:D0": "Synology",
    # QNAP
    "00:08:9B": "QNAP",
    "24:5E:BE": "QNAP",
    # Raspberry Pi
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    # TP-Link
    "14:CC:20": "TP-Link",
    "50:C7:BF": "TP-Link",
    "60:32:B1": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:25:E9": "TP-Link",
    # Ubiquiti
    "04:18:D6": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "24:A4:3C": "Ubiquiti",
    "44:D9:E7": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    # Netgear
    "00:14:6C": "Netgear",
    "28:C6:8E": "Netgear",
    "A0:04:60": "Netgear",
    "C0:3F:0E": "Netgear",
    # Dell
    "00:14:22": "Dell",
    "18:03:73": "Dell",
    "D4:BE:D9": "Dell",
    # HP
    "00:1E:0B": "HP",
    "3C:D9:2B": "HP",
    "D4:C9:EF": "HP",
    # Lenovo
    "00:21:CC": "Lenovo",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
    # Microsoft / Xbox / Surface
    "00:15:5D": "Hyper-V",
    "00:50:F2": "Microsoft",
    "28:18:78": "Microsoft",
    "7C:1E:52": "Microsoft",
    # Google / Nest
    "3C:5A:B4": "Google",
    "54:60:09": "Google",
    "F4:F5:D8": "Google",
    # Amazon / Echo / Fire
    "00:FC:8B": "Amazon",
    "44:65:0D": "Amazon",
    "68:54:FD": "Amazon",
    # Samsung
    "00:1A:8A": "Samsung",
    "34:23:BA": "Samsung",
    "8C:77:12": "Samsung",
    # Sony / PlayStation
    "00:1D:BA": "Sony",
    "70:9E:29": "Sony",
    "F8:46:1C": "Sony",
    # Nintendo
    "00:1F:32": "Nintendo",
    "58:BD:A3": "Nintendo",
    "98:B6:E9": "Nintendo",
    # Valve / Steam Deck
    "00:1B:63": "Valve",
    "BC:30:7D": "Valve",
    # LG
    "00:1E:75": "LG",
    "64:99:5D": "LG",
    "A8:23:FE": "LG",
    # MikroTik
    "00:0C:42": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "64:D1:54": "MikroTik",
    "D4:CA:6D": "MikroTik",
    # Cisco / Linksys
    "00:1B:D5": "Cisco",
    "00:24:14": "Cisco",
    "C0:56:27": "Linksys",
    # Gigabyte
    "1C:1B:0D": "Gigabyte",
    "40:8D:5C": "Gigabyte",
    "74:D4:35": "Gigabyte",
    # MSI
    "00:D8:61": "MSI",
    "4C:CC:6A": "MSI",
    "D8:CB:8A": "MSI",
    # ASRock
    "70:85:C2": "ASRock",
    "BC:5F:F4": "ASRock",
    # Virtualization
    "00:05:69": "VMware",
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    # IoT / Smart Home
    "24:0A:C4": "Espressif",
    "30:AE:A4": "Espressif",
    "A4:CF:12": "Espressif",
    "00:17:88": "Philips Hue",
    "00:0E:58": "Sonos",
    "B8:3E:59": "Roku",
    # Printers / Storage / Other
    "00:80:77": "Brother",
    "00:26:AB": "Epson",
    "00:1E:8F": "Canon",
    "00:90:A9": "Western Digital",
    "00:14:D1": "TRENDnet",
    "1C:7E:E5": "D-Link",
}

DEFAULT_REMOTE_PORTS: Tuple[int, ...] = (3389, 22, 445, 5985, 80, 443)

_ARP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\S+)",
    re.MULTILINE,
)
_RTT_RE = re.compile(r"(?:time|temps|zeit)\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
_TTL_RE = re.compile(r"ttl\s*[=:]\s*(\d+)", re.IGNORECASE)


@dataclass
class SubnetInfo:
    """Detected local IPv4 interface and /24 sweep prefix."""

    interface: str
    ip: str
    prefix: str
    netmask: str


@dataclass
class PingResult:
    """Measured ping and discovery result for a single LAN host."""

    ip: str
    alive: bool
    rtt_ms: Optional[float] = None
    ttl: Optional[int] = None
    os_hint: str = ""
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    open_ports: List[int] = field(default_factory=list)
    is_new: bool = False


def detect_local_subnets() -> List[SubnetInfo]:
    """Detect local IPv4 subnets via psutil, skipping loopback (127.*) and link-local (169.254.*)."""
    subnets: List[SubnetInfo] = []
    seen: Set[Tuple[str, str]] = set()
    try:
        if_addrs = psutil.net_if_addrs()
    except OSError as exc:
        logger.debug("psutil.net_if_addrs() failed: %s", exc)
        return subnets

    for iface, addrs in if_addrs.items():
        for addr in addrs:
            if addr.family != socket.AF_INET:
                continue
            ip = (addr.address or "").strip()
            if not ip or ip.startswith("127.") or ip.startswith("169.254.") or ip == "0.0.0.0":
                continue
            parts = ip.split(".")
            if len(parts) != 4:
                continue
            prefix = ".".join(parts[:3])
            netmask = (addr.netmask or "255.255.255.0").strip()
            key = (iface, ip)
            if key in seen:
                continue
            seen.add(key)
            subnets.append(SubnetInfo(interface=iface, ip=ip, prefix=prefix, netmask=netmask))
    return subnets


def _normalize_mac_colon(mac: str) -> str:
    clean = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(clean) != 12:
        return ""
    upper = clean.upper()
    return ":".join(upper[i:i + 2] for i in range(0, 12, 2))


def parse_arp_output(output: str) -> Dict[str, str]:
    """Parse `arp -a` output into `{ip: 'AA:BB:CC:DD:EE:FF'}`."""
    table: Dict[str, str] = {}
    for match in _ARP_LINE_RE.finditer(output or ""):
        ip, raw_mac, _kind = match.groups()
        mac = _normalize_mac_colon(raw_mac)
        if not mac or mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
            continue
        if mac.startswith("01:00:5E:") or mac.startswith("33:33:"):
            continue
        table[ip] = mac
    return table


def read_arp_table() -> Dict[str, str]:
    """Read the Windows ARP cache via `arp -a` and return `{ip: 'AA:BB:CC:DD:EE:FF'}`."""
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            creationflags=_CREATE_NO_WINDOW,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("arp -a failed: %s", exc)
        return {}
    return parse_arp_output(proc.stdout or "")


def lookup_oui_vendor(mac: str) -> str:
    """Look up a hardware vendor from a MAC address using the built-in OUI table."""
    clean = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(clean) < 6:
        return ""
    prefix = f"{clean[0:2]}:{clean[2:4]}:{clean[4:6]}".upper()
    return OUI_VENDORS.get(prefix, "")


def estimate_os_from_ttl(ttl: Optional[int]) -> str:
    """Estimate host OS family from ICMP reply TTL."""
    if ttl is None or ttl <= 0:
        return ""
    if ttl <= 64:
        return "Linux / NAS / macOS"
    if ttl <= 128:
        return "Windows"
    return "Network / Router"


def parse_ping_output(ip: str, output: str, returncode: int) -> PingResult:
    """Parse Windows `ping -n 1` output into a `PingResult` with RTT, TTL, and OS hint."""
    text = output or ""
    lower = text.lower()
    unreachable = (
        "destination host unreachable" in lower
        or "destination net unreachable" in lower
        or "request timed out" in lower
        or "transmit failed" in lower
    )

    rtt_ms: Optional[float] = None
    rtt_match = _RTT_RE.search(text)
    if rtt_match:
        op, val = rtt_match.groups()
        try:
            parsed = float(val)
            rtt_ms = 0.5 if (op == "<" and parsed <= 1.0) else parsed
        except ValueError:
            rtt_ms = None

    ttl: Optional[int] = None
    ttl_match = _TTL_RE.search(text)
    if ttl_match:
        try:
            ttl = int(ttl_match.group(1))
        except ValueError:
            ttl = None

    alive = (returncode == 0) and not unreachable and (ttl is not None or rtt_ms is not None)
    os_hint = estimate_os_from_ttl(ttl) if alive else ""
    return PingResult(
        ip=ip,
        alive=alive,
        rtt_ms=rtt_ms if alive else None,
        ttl=ttl if alive else None,
        os_hint=os_hint,
    )


def ping_with_metrics(ip: str, timeout_ms: int = 450) -> PingResult:
    """Ping a single IPv4 host and return latency, TTL, and OS hint metrics."""
    timeout_ms = max(100, int(timeout_ms))
    try:
        proc = subprocess.run(
            ["ping", "-n", "1", "-w", str(timeout_ms), ip],
            capture_output=True,
            text=True,
            creationflags=_CREATE_NO_WINDOW,
            timeout=max(3.0, timeout_ms / 1000.0 + 2.0),
        )
    except (OSError, subprocess.TimeoutExpired):
        return PingResult(ip=ip, alive=False)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return parse_ping_output(ip, combined, proc.returncode)


def resolve_hostname(ip: str) -> str:
    """Resolve an IPv4 address to a hostname via reverse DNS with fast fallback."""
    try:
        host, _aliases, _addrs = socket.gethostbyaddr(ip)
        return (host or "").strip()
    except (OSError, socket.herror, socket.gaierror):
        return ""


def probe_remote_ports(
    ip: str,
    ports: Sequence[int] = DEFAULT_REMOTE_PORTS,
    timeout: float = 0.35,
) -> List[int]:
    """Probe common TCP ports on `ip` and return those that accept connections."""
    open_ports: List[int] = []
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, int(port))) == 0:
                open_ports.append(int(port))
        except OSError:
            logger.debug("probe_remote_ports: OSError ignored", exc_info=True)
        finally:
            try:
                sock.close()
            except OSError:
                logger.debug("probe_remote_ports: OSError ignored", exc_info=True)
    return open_ports


def diff_lan_scans(prev_ips: Set[str], current_results: List[PingResult]) -> Set[str]:
    """Mark online hosts absent from `prev_ips` as `is_new=True` and return the new IP set."""
    new_ips: Set[str] = set()
    for res in current_results:
        if res.alive and res.ip not in prev_ips:
            res.is_new = True
            new_ips.add(res.ip)
        else:
            res.is_new = False
    return new_ips


def export_lan_csv(results: Iterable[PingResult]) -> str:
    """Serialize LAN discovery results to CSV text."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "IP Address",
        "Status",
        "Hostname",
        "MAC Address",
        "Vendor",
        "Latency (ms)",
        "TTL",
        "OS Hint",
        "Open Ports",
        "New",
    ])
    for r in results:
        writer.writerow([
            r.ip,
            "Online" if r.alive else "Offline",
            r.hostname,
            r.mac,
            r.vendor,
            "" if r.rtt_ms is None else f"{r.rtt_ms:g}",
            "" if r.ttl is None else str(r.ttl),
            r.os_hint,
            ",".join(str(p) for p in r.open_ports),
            "Yes" if r.is_new else "No",
        ])
    return buf.getvalue()


def export_lan_json(results: Iterable[PingResult]) -> str:
    """Serialize LAN discovery results to formatted JSON text."""
    return json.dumps([asdict(r) for r in results], indent=2)
