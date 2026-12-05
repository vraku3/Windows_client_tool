"""Socket Forensics & Live Port Auditor — Qt-free engine.

Standalone Windows 10/11 client / workgroup engine providing:
- Live TCP/UDP socket enumeration with cached process metadata
- Risk flagging (exposed 0.0.0.0/:: listeners, external peers, temp-folder executables)
- Socket state summary counts
- Port Conflict Resolver (find_port_holders)
- Native IPv4 TCP connection termination via iphlpapi.SetTcpEntry (MIB_TCP_STATE_DELETE_TCB)
- Outbound Windows Firewall process blocking via netsh advfirewall
- Ephemeral TCP port pool usage calculation
- Snapshot diffing (mark newly appeared connections)
- CSV and JSON export

ZERO PyQt6 imports in this module.
"""
from __future__ import annotations

import csv
import ctypes
import io
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import subprocess
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Set, Tuple

import psutil

logger = logging.getLogger(__name__)

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

DEFAULT_EPHEMERAL_START = 49152
DEFAULT_EPHEMERAL_COUNT = 16384

MIB_TCP_STATE_DELETE_TCB = 12

_EXPOSED_BIND_ADDRS = frozenset({"0.0.0.0", "::", ""})

_SUSPICIOUS_PATH_MARKERS = (
    "\\temp\\",
    "\\appdata\\local\\temp\\",
)


@dataclass
class SocketEntry:
    """Single TCP or UDP socket with process attribution and risk flags."""

    proto: str  # "TCP" | "UDP"
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    pid: int
    process_name: str
    exe_path: str
    exposed_all_interfaces: bool
    is_external: bool
    suspicious_path: bool
    is_new: bool = False

    def snapshot_key(self) -> Tuple[str, str, int, str, int, int]:
        """Stable tuple key used for snapshot diffing."""
        return (
            self.proto,
            self.local_ip,
            self.local_port,
            self.remote_ip,
            self.remote_port,
            self.pid,
        )


def _is_external_ip(ip_str: str) -> bool:
    """Return True if `ip_str` is a non-empty, globally routable IP address."""
    if not ip_str:
        return False
    # Strip IPv6 zone identifier (e.g. "fe80::1%12")
    clean = ip_str.split("%", 1)[0].strip()
    if not clean or clean in ("0.0.0.0", "::", "*"):
        return False
    try:
        addr = ipaddress.ip_address(clean)
        return bool(addr.is_global)
    except ValueError:
        return False


def _is_suspicious_exe_path(exe_path: str) -> bool:
    """Return True if the executable path resides inside a Temp directory."""
    if not exe_path:
        return False
    normalized = exe_path.replace("/", "\\").lower()
    return any(marker in normalized for marker in _SUSPICIOUS_PATH_MARKERS)


def _lookup_process_info(
    pid: Optional[int],
    cache: Dict[int, Tuple[str, str]],
) -> Tuple[str, str]:
    """Resolve `(process_name, exe_path)` for `pid`, using `cache`."""
    if pid is None or pid <= 0:
        return ("System" if pid == 4 else "Idle / System", "")
    if pid in cache:
        return cache[pid]

    name = ""
    exe = ""
    try:
        proc = psutil.Process(pid)
        try:
            name = proc.name() or ""
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            name = ""
        try:
            exe = proc.exe() or ""
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            exe = ""
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        logger.debug("_lookup_process_info: (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError) ignored", exc_info=True)

    if not name and pid == 4:
        name = "System"
    result = (name, exe)
    cache[pid] = result
    return result


def _extract_addr(addr: object) -> Tuple[str, int]:
    """Extract `(ip, port)` from a psutil `addr` namedtuple, SimpleNamespace, or 2-tuple."""
    if not addr:
        return ("", 0)
    if hasattr(addr, "ip") and hasattr(addr, "port"):
        return (str(getattr(addr, "ip") or ""), int(getattr(addr, "port") or 0))
    return (str(addr[0] or ""), int(addr[1] or 0))  # type: ignore[index]


def snapshot_sockets() -> List[SocketEntry]:
    """Enumerate live IPv4/IPv6 TCP and UDP sockets with process info and risk flags."""
    entries: List[SocketEntry] = []
    proc_cache: Dict[int, Tuple[str, str]] = {}

    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as exc:
        logger.warning("psutil.net_connections failed: %s", exc)
        return entries

    for conn in conns:
        if conn.type == socket.SOCK_STREAM:
            proto = "TCP"
        elif conn.type == socket.SOCK_DGRAM:
            proto = "UDP"
        else:
            continue

        local_ip, local_port = _extract_addr(conn.laddr)
        remote_ip, remote_port = _extract_addr(conn.raddr)

        raw_state = (conn.status or "").upper()
        if proto == "UDP" and raw_state == "NONE":
            state = ""
        else:
            state = raw_state

        pid = int(conn.pid) if conn.pid is not None else 0
        proc_name, exe_path = _lookup_process_info(conn.pid, proc_cache)

        exposed = (state == "LISTEN") and (local_ip in _EXPOSED_BIND_ADDRS)
        is_ext = _is_external_ip(remote_ip)
        suspicious = _is_suspicious_exe_path(exe_path)

        entries.append(
            SocketEntry(
                proto=proto,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state=state,
                pid=pid,
                process_name=proc_name,
                exe_path=exe_path,
                exposed_all_interfaces=exposed,
                is_external=is_ext,
                suspicious_path=suspicious,
                is_new=False,
            )
        )

    return entries


def summarize_socket_states(entries: List[SocketEntry]) -> Dict[str, int]:
    """Count key TCP states, UDP sockets, exposed listeners, and suspicious paths."""
    counts: Dict[str, int] = {
        "ESTABLISHED": 0,
        "LISTEN": 0,
        "TIME_WAIT": 0,
        "CLOSE_WAIT": 0,
        "SYN_SENT": 0,
        "UDP": 0,
        "exposed": 0,
        "suspicious": 0,
    }
    for entry in entries:
        proto = (entry.proto or "").upper()
        state = (entry.state or "").upper()
        if proto == "UDP":
            counts["UDP"] += 1
        elif state in counts:
            counts[state] += 1
        if entry.exposed_all_interfaces:
            counts["exposed"] += 1
        if entry.suspicious_path:
            counts["suspicious"] += 1
    return counts


def find_port_holders(
    port: int,
    entries: Optional[List[SocketEntry]] = None,
) -> List[SocketEntry]:
    """Port Conflict Resolver: return sockets bound to local `port`."""
    if entries is None:
        entries = snapshot_sockets()
    target = int(port)
    return [e for e in entries if e.local_port == target]


class _MIB_TCPROW(ctypes.Structure):
    """Win32 MIB_TCPROW structure for iphlpapi.SetTcpEntry."""

    _fields_ = [
        ("dwState", ctypes.c_uint32),
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwRemoteAddr", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
    ]


def _ipv4_to_dword(ip_str: str) -> int:
    """Convert an IPv4 dotted string to Win32 network-order DWORD."""
    addr = ipaddress.ip_address(ip_str.strip())
    if addr.version != 4:
        raise ValueError("IPv6 addresses are not supported by SetTcpEntry")
    packed = socket.inet_aton(str(addr))
    return struct.unpack("<I", packed)[0]


def kill_tcp_connection(
    local_ip: str,
    local_port: int,
    remote_ip: str,
    remote_port: int,
) -> Tuple[bool, str]:
    """Terminate an active IPv4 TCP connection using native iphlpapi.SetTcpEntry.

    Sets `dwState = MIB_TCP_STATE_DELETE_TCB` (12). Requires Administrator
    privileges on Windows.
    """
    try:
        lport = int(local_port)
        rport = int(remote_port)
    except (TypeError, ValueError):
        return (False, "Invalid port number.")

    if not (0 <= lport <= 65535 and 0 <= rport <= 65535):
        return (False, "Port number must be between 0 and 65535.")

    try:
        local_addr_dw = _ipv4_to_dword(local_ip)
        remote_addr_dw = _ipv4_to_dword(remote_ip)
    except ValueError as exc:
        return (False, f"IPv4 address required for SetTcpEntry: {exc}")

    row = _MIB_TCPROW(
        dwState=MIB_TCP_STATE_DELETE_TCB,
        dwLocalAddr=local_addr_dw,
        dwLocalPort=socket.htons(lport),
        dwRemoteAddr=remote_addr_dw,
        dwRemotePort=socket.htons(rport),
    )

    try:
        iphlpapi = ctypes.windll.iphlpapi
        ret = int(iphlpapi.SetTcpEntry(ctypes.byref(row)))
    except (AttributeError, OSError) as exc:
        return (False, f"Failed to invoke iphlpapi.SetTcpEntry: {exc}")

    if ret == 0:
        return (
            True,
            f"Terminated TCP connection {local_ip}:{lport} -> {remote_ip}:{rport}.",
        )
    if ret == 5:
        return (
            False,
            "Access denied (error 5): Administrator privileges are required to terminate TCP connections.",
        )
    if ret in (87, 317, 1168):
        return (
            False,
            f"Connection not found or already closed (SetTcpEntry error {ret}).",
        )
    return (False, f"SetTcpEntry failed with Windows error code {ret}.")


def block_process_outbound_firewall(
    exe_path: str,
    rule_name: str = "",
) -> Tuple[bool, str]:
    """Add a Windows Defender Firewall outbound block rule for `exe_path`."""
    cleaned = (exe_path or "").strip()
    if not cleaned:
        return (False, "Executable path is empty; cannot create firewall rule.")

    effective_name = (rule_name or "").strip()
    if not effective_name:
        base = os.path.basename(cleaned) or "process"
        effective_name = f"WinClientTool Block Outbound - {base}"

    cmd = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={effective_name}",
        "dir=out",
        "action=block",
        f"program={cleaned}",
        "enable=yes",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
            creationflags=_CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        return (False, "netsh.exe was not found on this system.")
    except subprocess.TimeoutExpired:
        return (False, "Timed out waiting for netsh advfirewall.")
    except OSError as exc:
        return (False, f"Failed to run netsh advfirewall: {exc}")

    output = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode == 0:
        return (True, f"Outbound firewall block rule '{effective_name}' created for {cleaned}.")
    detail = err or output or f"exit code {proc.returncode}"
    return (False, f"Failed to add firewall rule: {detail}")


def parse_dynamic_port_output(text: str) -> Tuple[int, int]:
    """Parse `netsh int ipv4 show dynamicport tcp` output into `(start, count)`."""
    start = DEFAULT_EPHEMERAL_START
    count = DEFAULT_EPHEMERAL_COUNT

    m_start = re.search(r"Start\s+Port\s*:\s*(\d+)", text or "", re.IGNORECASE)
    if m_start:
        try:
            start = int(m_start.group(1))
        except ValueError:
            logger.debug("parse_dynamic_port_output: ValueError ignored", exc_info=True)

    m_count = re.search(r"Number\s+of\s+Ports\s*:\s*(\d+)", text or "", re.IGNORECASE)
    if m_count:
        try:
            count = int(m_count.group(1))
        except ValueError:
            logger.debug("parse_dynamic_port_output: ValueError ignored", exc_info=True)

    return (start, count)


def get_ephemeral_port_usage(
    entries: Optional[List[SocketEntry]] = None,
) -> Dict[str, object]:
    """Query dynamic TCP port range and count active TCP sockets in that range.

    Returns dict with keys: `start`, `count`, `used`, `pct`.
    """
    start = DEFAULT_EPHEMERAL_START
    count = DEFAULT_EPHEMERAL_COUNT

    try:
        proc = subprocess.run(
            ["netsh", "int", "ipv4", "show", "dynamicport", "tcp"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0 and proc.stdout:
            start, count = parse_dynamic_port_output(proc.stdout)
    except Exception as exc:
        logger.debug("netsh dynamicport query failed, using defaults: %s", exc)

    if entries is None:
        entries = snapshot_sockets()

    end = start + count - 1
    used = sum(
        1
        for e in entries
        if (e.proto or "").upper() == "TCP" and start <= e.local_port <= end
    )
    pct = round((used / count) * 100.0, 2) if count > 0 else 0.0
    return {
        "start": start,
        "count": count,
        "used": used,
        "pct": pct,
    }


def diff_socket_snapshots(
    prev_keys: Set[Tuple[str, str, int, str, int, int]],
    current: List[SocketEntry],
) -> Set[Tuple[str, str, int, str, int, int]]:
    """Mark `entry.is_new = True` for entries not in `prev_keys`; return current key set."""
    current_keys: Set[Tuple[str, str, int, str, int, int]] = set()
    for entry in current:
        key = entry.snapshot_key()
        current_keys.add(key)
        entry.is_new = key not in prev_keys
    return current_keys


_CSV_FIELDS = (
    "proto",
    "local_ip",
    "local_port",
    "remote_ip",
    "remote_port",
    "state",
    "pid",
    "process_name",
    "exe_path",
    "exposed_all_interfaces",
    "is_external",
    "suspicious_path",
    "is_new",
)


def export_sockets_csv(entries: List[SocketEntry]) -> str:
    """Serialize `SocketEntry` list to RFC 4180 CSV text."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for entry in entries:
        writer.writerow(asdict(entry))
    return buf.getvalue()


def export_sockets_json(entries: List[SocketEntry]) -> str:
    """Serialize `SocketEntry` list to pretty-printed JSON."""
    return json.dumps([asdict(e) for e in entries], indent=2)
