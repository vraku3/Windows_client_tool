"""Unified Windows network interface discovery."""
from __future__ import annotations

import os
import re
import socket
import subprocess
from typing import Optional

import psutil

from modules.packet_analyzer.capture.base import CaptureInterface
import logging

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000


def pktmon_exe() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "PktMon.exe")


def _probe_pktmon_components() -> dict[str, str]:
    """Return mapping of normalized MAC (lowercase) -> pktmon component ID.

    Supports both single-line table output and Windows 11 22H2+ multi-line blocks.
    """
    mac_to_id: dict[str, str] = {}
    exe = pktmon_exe()
    if not os.path.isfile(exe):
        return mac_to_id
    try:
        res = subprocess.run(
            [exe, "comp", "list"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL,
            timeout=5,
        )
        if res.returncode != 0:
            return mac_to_id
        # Single-line format: "   12  AA-BB-CC-DD-EE-FF  Intel(R) Wi-Fi 6E AX211"
        single_pat = re.compile(r"^\s*(\d+)\s+([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\s+(.+)$")
        # Multi-line Win11 format: "Id: 12" followed later by "MAC Address: AA-BB-CC-DD-EE-FF"
        id_pat = re.compile(r"^\s*Id\s*:\s*(\d+)", re.IGNORECASE)
        mac_pat = re.compile(r"([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})")
        cur_id = ""
        for line in res.stdout.splitlines():
            m = single_pat.match(line)
            if m:
                comp_id, mac_dash, _name = m.groups()
                mac_to_id[mac_dash.replace("-", ":").lower()] = comp_id
                cur_id = ""
                continue
            mid = id_pat.match(line)
            if mid:
                cur_id = mid.group(1)
                continue
            if cur_id and "mac" in line.lower():
                mmac = mac_pat.search(line)
                if mmac:
                    mac_to_id[mmac.group(1).replace("-", ":").lower()] = cur_id
    except Exception:
        logger.warning("_probe_pktmon_components: run() failed", exc_info=True)
    return mac_to_id


def _probe_tshark_interfaces(tshark_path: Optional[str]) -> dict[str, str]:
    """Return mapping of friendly name (lower) or '__loopback__' -> tshark interface index."""
    name_to_id: dict[str, str] = {}
    if not tshark_path:
        return name_to_id
    try:
        res = subprocess.run(
            [tshark_path, "-D"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL,
            timeout=5,
        )
        if res.returncode != 0:
            return name_to_id
        # Format: "1. \Device\NPF_{GUID} (Ethernet)"
        pat = re.compile(r"^(\d+)\.\s+(\S+)\s+\((.+)\)\s*$")
        for line in res.stdout.splitlines():
            m = pat.match(line.strip())
            if m:
                idx, dev, friendly = m.groups()
                name_to_id[friendly.strip().lower()] = idx
                if "npf_loopback" in dev.lower() or "loopback" in friendly.lower():
                    name_to_id["__loopback__"] = idx
    except Exception:
        logger.warning("_probe_tshark_interfaces: run() failed", exc_info=True)
    return name_to_id


def list_capture_interfaces(tshark_path: Optional[str] = None) -> list[CaptureInterface]:
    """Enumerate local Windows interfaces with IPv4, IPv6, MAC, and backend IDs."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    pktmon_map = _probe_pktmon_components()
    tshark_map = _probe_tshark_interfaces(tshark_path)

    result: list[CaptureInterface] = []
    for name, snic_list in addrs.items():
        ipv4 = ""
        ipv6 = ""
        mac = ""
        for snic in snic_list:
            if snic.family == socket.AF_INET and not ipv4:
                ipv4 = snic.address
            elif snic.family == socket.AF_INET6 and not ipv6:
                ipv6 = snic.address.split("%")[0]
            elif getattr(psutil, "AF_LINK", -1) == snic.family and not mac:
                mac = snic.address.replace("-", ":").lower()

        st = stats.get(name)
        is_up = bool(st.isup) if st else True
        is_loopback = ipv4.startswith("127.") or "loopback" in name.lower()

        result.append(
            CaptureInterface(
                id=name,
                name=name,
                ipv4=ipv4,
                ipv6=ipv6,
                mac=mac,
                is_up=is_up,
                is_loopback=is_loopback,
                pktmon_id=pktmon_map.get(mac, ""),
                tshark_id=tshark_map.get(name.lower(), "")
                or (tshark_map.get("__loopback__", "") if is_loopback else ""),
            )
        )

    # Sort: Up with real IPv4 first, then Up non-loopback, then loopback, then Down
    def _sort_key(iface: CaptureInterface) -> tuple:
        has_real_v4 = bool(iface.ipv4 and not iface.ipv4.startswith(("127.", "169.254.")))
        return (
            0 if iface.is_up else 1,
            0 if (has_real_v4 and not iface.is_loopback) else 1,
            1 if iface.is_loopback else 0,
            iface.name.lower(),
        )

    result.sort(key=_sort_key)
    return result
