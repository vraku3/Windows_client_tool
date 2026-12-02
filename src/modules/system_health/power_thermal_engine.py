"""Power & Thermal Diagnostics Engine for System Health.

Pure Python (Qt-free), SAC/CLM-safe. Uses native ``powercfg.exe`` and
``wevtutil.exe`` with ``CREATE_NO_WINDOW`` — zero PowerShell required.
"""
from __future__ import annotations

import logging
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from core.windows_utils import system32

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000
_FOURTEEN_DAYS_MS = 14 * 24 * 60 * 60 * 1000

_REQUEST_SECTIONS = frozenset({
    "DISPLAY",
    "SYSTEM",
    "AWAYMODE",
    "EXECUTION",
    "PERFBOOST",
    "ACTIVELOCKSCREEN",
})

# (subgroup_alias_or_guid, setting_guid, display_subgroup, fallback_setting_name)
_KEY_POWER_SETTINGS: List[Tuple[str, str, str, str]] = [
    (
        "SUB_PROCESSOR",
        "893dee8e-2bef-41e0-89c6-b55d0929964c",
        "Processor",
        "Minimum processor state",
    ),
    (
        "SUB_PROCESSOR",
        "bc5038f7-23e0-4960-96da-33abaf5935ec",
        "Processor",
        "Maximum processor state",
    ),
    (
        "SUB_PROCESSOR",
        "be337238-0d82-4146-a960-4f3749d470c7",
        "Processor",
        "Processor performance boost mode",
    ),
    (
        "SUB_PCIEXPRESS",
        "ee12f906-d277-404b-b6da-e5fa1a576df5",
        "PCI Express",
        "Link State Power Management (ASPM)",
    ),
    (
        "2a737441-1930-4402-8d77-b2bebba308a3",
        "48e6b7a6-50f5-4782-a5d4-53bb8f07e226",
        "USB",
        "USB selective suspend setting",
    ),
    (
        "SUB_DISK",
        "6738e2c4-e8a5-4a42-b16a-e040e769756e",
        "Disk",
        "Turn off hard disk after",
    ),
]


@dataclass
class PowerSettingEntry:
    subgroup: str
    setting: str
    ac_value: str
    dc_value: str


@dataclass
class PowerRequestEntry:
    category: str
    requester: str
    reason: str


@dataclass
class PowerThermalSnapshot:
    active_plan_name: str = ""
    active_plan_guid: str = ""
    last_wake: str = ""
    wake_timers: List[str] = field(default_factory=list)
    wake_armed_devices: List[str] = field(default_factory=list)
    power_requests: List[PowerRequestEntry] = field(default_factory=list)
    key_settings: List[PowerSettingEntry] = field(default_factory=list)
    throttling_events_14d: int = 0
    notes: List[str] = field(default_factory=list)


def _powercfg_exe() -> str:
    candidate = os.path.join(system32(), "powercfg.exe")
    return candidate if os.path.isfile(candidate) else "powercfg.exe"


def _wevtutil_exe() -> str:
    candidate = os.path.join(system32(), "wevtutil.exe")
    return candidate if os.path.isfile(candidate) else "wevtutil.exe"


def _is_privilege_error(text: str) -> bool:
    low = (text or "").lower()
    return (
        "requires administrator privileges" in low
        or "access is denied" in low
        or "elevated command prompt" in low
    )


def _run_native(args: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"Command timed out after {timeout}s"
    except OSError as exc:
        return -1, "", str(exc)


# ── Parsers (pure, deterministic) ─────────────────────────────────────


def parse_active_scheme(text: str) -> Tuple[str, str]:
    """Parse ``powercfg /getactivescheme`` output into ``(guid, name)``."""
    if not text:
        return "", ""
    m = re.search(
        r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*\(([^)]+)\)",
        text,
    )
    if m:
        return m.group(1).strip(), m.group(2).strip()
    m_guid = re.search(
        r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        text,
    )
    if m_guid:
        return m_guid.group(1).strip(), ""
    return "", ""


def parse_power_requests(text: str) -> List[PowerRequestEntry]:
    """Parse ``powercfg /requests`` sections into ``PowerRequestEntry`` items.

    Handles ``DISPLAY:``, ``SYSTEM:``, ``AWAYMODE:``, ``EXECUTION:``, and
    ``PERFBOOST:`` sections, ignoring ``None.`` placeholders.
    """
    if not text or _is_privilege_error(text):
        return []

    entries: List[PowerRequestEntry] = []
    current_section: Optional[str] = None
    current_requester: Optional[str] = None
    current_reasons: List[str] = []

    def _flush() -> None:
        nonlocal current_requester, current_reasons
        if current_section and current_requester:
            entries.append(
                PowerRequestEntry(
                    category=current_section,
                    requester=current_requester,
                    reason=" ".join(current_reasons).strip(),
                )
            )
        current_requester = None
        current_reasons = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            _flush()
            continue

        sec_match = re.match(r"^([A-Z_]+):\s*$", line)
        if sec_match and sec_match.group(1) in _REQUEST_SECTIONS:
            _flush()
            current_section = sec_match.group(1)
            continue

        if current_section is None:
            continue

        if line.rstrip(".").lower() == "none":
            _flush()
            continue

        if line.startswith("["):
            _flush()
            current_requester = line
        elif current_requester is not None:
            current_reasons.append(line)
        else:
            current_requester = line

    _flush()
    return entries


def parse_wake_armed(text: str) -> List[str]:
    """Parse ``powercfg /devicequery wake_armed`` output, ignoring ``NONE``."""
    if not text or _is_privilege_error(text):
        return []
    devices: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.upper() == "NONE":
            continue
        devices.append(line)
    return devices


def parse_wake_timers(text: str) -> List[str]:
    """Parse ``powercfg /waketimers`` output, ignoring empty/no-timer notices."""
    if not text or _is_privilege_error(text):
        return []
    low = text.lower()
    if "there are no active wake timers" in low:
        return []

    timers: List[str] = []
    current: Optional[str] = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            if current:
                timers.append(current)
                current = None
            continue
        if stripped.lower().startswith("reason:") and current is not None:
            current = f"{current} — {stripped}"
        elif stripped.lower().startswith("timer set by"):
            if current:
                timers.append(current)
            current = stripped
        else:
            if current is not None:
                current = f"{current} {stripped}"
            else:
                current = stripped

    if current:
        timers.append(current)
    return timers


def parse_last_wake(text: str) -> str:
    """Summarize ``powercfg /lastwake`` into a concise human-readable line."""
    if not text:
        return "Unavailable"
    if _is_privilege_error(text):
        return "Requires administrator privileges"

    m_count = re.search(r"Wake History Count\s*-\s*(\d+)", text, re.IGNORECASE)
    if m_count and int(m_count.group(1)) == 0:
        return "None recorded (0)"

    friendly = re.search(r"Friendly Name:\s*(.+)", text, re.IGNORECASE)
    desc = re.search(r"Description:\s*(.+)", text, re.IGNORECASE)
    wtype = re.search(r"Type:\s*(.+)", text, re.IGNORECASE)

    parts: List[str] = []
    if friendly and friendly.group(1).strip():
        parts.append(friendly.group(1).strip())
    elif desc and desc.group(1).strip():
        parts.append(desc.group(1).strip())
    if wtype and wtype.group(1).strip():
        wt = wtype.group(1).strip()
        if not parts or wt.lower() not in parts[0].lower():
            parts.append(wt)

    if parts:
        return " — ".join(parts)

    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return "Unavailable"


def _format_setting_value(
    hex_val: str,
    possible_names: Dict[int, str],
    units: str,
) -> str:
    try:
        idx = int(hex_val.strip(), 16)
    except ValueError:
        return hex_val.strip()

    if idx in possible_names:
        return possible_names[idx]

    u = (units or "").strip()
    if u == "%":
        return f"{idx}%"
    if u.lower() == "seconds":
        if idx == 0:
            return "Never (0s)"
        if idx % 60 == 0:
            return f"{idx // 60} min"
        return f"{idx}s"
    if u:
        return f"{idx} {u}"
    return str(idx)


def _parse_single_setting_output(
    text: str,
    subgroup_label: str,
    fallback_name: str,
) -> Optional[PowerSettingEntry]:
    if not text:
        return None

    m_name = re.search(r"Power Setting GUID:\s*[0-9a-fA-F-]+\s*\(([^)]+)\)", text)
    setting_name = m_name.group(1).strip() if m_name else fallback_name

    possible_names: Dict[int, str] = {}
    pending_idx: Optional[int] = None
    units = ""
    ac_hex: Optional[str] = None
    dc_hex: Optional[str] = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        m_idx = re.match(r"Possible Setting Index:\s*(\d+)", line, re.IGNORECASE)
        if m_idx:
            pending_idx = int(m_idx.group(1), 10)
            continue
        m_fname = re.match(r"Possible Setting Friendly Name:\s*(.+)", line, re.IGNORECASE)
        if m_fname and pending_idx is not None:
            possible_names[pending_idx] = m_fname.group(1).strip()
            pending_idx = None
            continue
        m_units = re.match(r"Possible Settings units:\s*(.+)", line, re.IGNORECASE)
        if m_units:
            units = m_units.group(1).strip()
            continue
        m_ac = re.match(r"Current AC Power Setting Index:\s*(0x[0-9a-fA-F]+)", line, re.IGNORECASE)
        if m_ac:
            ac_hex = m_ac.group(1)
            continue
        m_dc = re.match(r"Current DC Power Setting Index:\s*(0x[0-9a-fA-F]+)", line, re.IGNORECASE)
        if m_dc:
            dc_hex = m_dc.group(1)
            continue

    if ac_hex is None and dc_hex is None:
        return None

    ac_str = _format_setting_value(ac_hex, possible_names, units) if ac_hex is not None else "N/A"
    dc_str = _format_setting_value(dc_hex, possible_names, units) if dc_hex is not None else "N/A"
    return PowerSettingEntry(
        subgroup=subgroup_label,
        setting=setting_name,
        ac_value=ac_str,
        dc_value=dc_str,
    )


# ── Live System Queries ───────────────────────────────────────────────


def query_key_power_settings() -> List[PowerSettingEntry]:
    """Query key AC/DC power settings for ``SCHEME_CURRENT``.

    Covers Processor Min/Max state & Boost Mode, PCIe ASPM, USB Selective
    Suspend, and Disk Idle Timeout.
    """
    exe = _powercfg_exe()
    results: List[PowerSettingEntry] = []

    for subgroup_id, setting_guid, subgroup_label, fallback_name in _KEY_POWER_SETTINGS:
        # /qh reveals hidden settings such as Processor performance boost mode
        rc, out, _err = _run_native([exe, "/qh", "SCHEME_CURRENT", subgroup_id, setting_guid], timeout=10)
        entry = _parse_single_setting_output(out, subgroup_label, fallback_name) if rc == 0 else None
        if entry is None:
            rc2, out2, _err2 = _run_native([exe, "/query", "SCHEME_CURRENT", subgroup_id, setting_guid], timeout=10)
            if rc2 == 0:
                entry = _parse_single_setting_output(out2, subgroup_label, fallback_name)
        if entry is not None:
            results.append(entry)

    return results


def count_thermal_throttling_14d() -> int:
    """Count Kernel-Processor-Power EventID 37 (firmware speed limit) in last 14 days."""
    exe = _wevtutil_exe()
    xpath = (
        "*[System["
        "Provider[@Name='Microsoft-Windows-Kernel-Processor-Power'] "
        "and EventID=37 "
        f"and TimeCreated[timediff(@SystemTime) <= {_FOURTEEN_DAYS_MS}]"
        "]]"
    )
    rc, out, _err = _run_native([exe, "qe", "System", f"/q:{xpath}", "/f:xml"], timeout=15)
    if rc != 0 or not out.strip():
        return 0

    cleaned = out.strip()
    try:
        root = ET.fromstring(f"<Events>{cleaned}</Events>")
        return sum(1 for child in root if child.tag.endswith("Event"))
    except ET.ParseError:
        return len(re.findall(r"<Event[\s>]", cleaned))


def collect_power_thermal(
    is_cancelled: Callable[[], bool] = lambda: False,
) -> PowerThermalSnapshot:
    """Collect a complete Power & Thermal diagnostics snapshot."""
    snap = PowerThermalSnapshot()
    exe = _powercfg_exe()

    if is_cancelled():
        return snap

    # 1. Active power scheme
    rc, out, err = _run_native([exe, "/getactivescheme"], timeout=10)
    if rc == 0:
        guid, name = parse_active_scheme(out)
        snap.active_plan_guid = guid
        snap.active_plan_name = name or "Unknown"
    else:
        snap.active_plan_name = "Unknown"
        if err.strip():
            snap.notes.append(f"Active scheme unavailable: {err.strip()}")

    if is_cancelled():
        return snap

    # 2. Last wake source
    rc, out, err = _run_native([exe, "/lastwake"], timeout=10)
    combined = out or err
    snap.last_wake = parse_last_wake(combined)

    if is_cancelled():
        return snap

    # 3. Active wake timers (requires elevation on Windows)
    rc, out, err = _run_native([exe, "/waketimers"], timeout=10)
    combined = out or err
    if _is_privilege_error(combined):
        snap.notes.append("Wake timers require Administrator privileges.")
    elif rc == 0:
        snap.wake_timers = parse_wake_timers(out)

    if is_cancelled():
        return snap

    # 4. Wake-armed devices
    rc, out, err = _run_native([exe, "/devicequery", "wake_armed"], timeout=10)
    if rc == 0:
        snap.wake_armed_devices = parse_wake_armed(out)
    elif _is_privilege_error(out or err):
        snap.notes.append("Wake-armed devices require Administrator privileges.")

    if is_cancelled():
        return snap

    # 5. Active power requests (requires elevation on Windows)
    rc, out, err = _run_native([exe, "/requests"], timeout=10)
    combined = out or err
    if _is_privilege_error(combined):
        snap.notes.append("Active power requests require Administrator privileges.")
    elif rc == 0:
        snap.power_requests = parse_power_requests(out)

    if is_cancelled():
        return snap

    # 6. Key AC/DC power settings
    snap.key_settings = query_key_power_settings()

    if is_cancelled():
        return snap

    # 7. Thermal / firmware throttling events in last 14 days
    snap.throttling_events_14d = count_thermal_throttling_14d()

    return snap


# ── Actions ───────────────────────────────────────────────────────────


def disarm_wake_device(device_name: str) -> Tuple[bool, str]:
    """Disable wake capability for a single wake-armed device via ``powercfg``."""
    name = (device_name or "").strip()
    if not name:
        return False, "No device name specified."

    exe = _powercfg_exe()
    rc, out, err = _run_native([exe, "/devicedisablewake", name], timeout=15)
    combined = (err or out or "").strip()
    if rc == 0:
        return True, f"Disabled wake capability for '{name}'."
    if _is_privilege_error(combined):
        return False, "Disarming wake devices requires Administrator privileges."
    return False, combined or f"powercfg exited with code {rc}."


def generate_energy_report(output_html: str) -> Tuple[bool, str]:
    """Run ``powercfg /energy /duration 5 /output <output_html>`` (timeout 30s)."""
    target = (output_html or "").strip()
    if not target:
        return False, "No output HTML path specified."

    exe = _powercfg_exe()
    rc, out, err = _run_native(
        [exe, "/energy", "/duration", "5", "/output", target],
        timeout=30,
    )
    combined = (err or out or "").strip()
    if rc == 0:
        return True, target
    if _is_privilege_error(combined):
        return False, "Generating an Energy Report requires Administrator privileges."
    return False, combined or f"powercfg /energy exited with code {rc}."
