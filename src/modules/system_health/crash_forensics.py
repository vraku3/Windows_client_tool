"""Crash & Stability Forensics Engine for System Health.

Pure Python (Qt-free), SAC/CLM-safe. Uses native file-system inspection and
``wevtutil.exe`` XML event queries with ``CREATE_NO_WINDOW`` — never invokes
PowerShell or ``Add-Type``.
"""
from __future__ import annotations

import logging
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from core.windows_utils import system32, system_root

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000
MAX_DUMP_FILES = 100


@dataclass
class BugCheckEntry:
    timestamp: str
    code_hex: str
    stop_name: str
    parameters: str
    dump_file: str


@dataclass
class DumpFileEntry:
    name: str
    subsystem: str
    size_mb: float
    modified: str
    full_path: str


@dataclass
class AppCrashEntry:
    app_name: str
    crashes: int
    hangs: int
    latest: str


@dataclass
class CrashForensicsSnapshot:
    bugchecks: List[BugCheckEntry] = field(default_factory=list)
    dumps: List[DumpFileEntry] = field(default_factory=list)
    app_crashes: List[AppCrashEntry] = field(default_factory=list)
    total_dump_mb: float = 0.0
    notes: List[str] = field(default_factory=list)


#: Canonical uppercase hex stop-code names (normalized without leading zeros).
BUGCHECK_NAMES: Dict[str, str] = {
    "0xA": "IRQL_NOT_LESS_OR_EQUAL",
    "0x1A": "MEMORY_MANAGEMENT",
    "0x1E": "KMODE_EXCEPTION_NOT_HANDLED",
    "0x3B": "SYSTEM_SERVICE_EXCEPTION",
    "0x50": "PAGE_FAULT_IN_NONPAGED_AREA",
    "0x7A": "KERNEL_DATA_INPAGE_ERROR",
    "0x7B": "INACCESSIBLE_BOOT_DEVICE",
    "0x7E": "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
    "0x9F": "DRIVER_POWER_STATE_FAILURE",
    "0xBE": "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
    "0xC2": "BAD_POOL_CALLER",
    "0xC5": "DRIVER_CORRUPTED_EXPOOL",
    "0xD1": "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
    "0xEF": "CRITICAL_PROCESS_DIED",
    "0xF4": "CRITICAL_OBJECT_TERMINATION",
    "0x101": "CLOCK_WATCHDOG_TIMEOUT",
    "0x109": "CRITICAL_STRUCTURE_CORRUPTION",
    "0x10E": "VIDEO_MEMORY_MANAGEMENT_INTERNAL",
    "0x113": "VIDEO_DXGKRNL_FATAL_ERROR",
    "0x116": "VIDEO_TDR_FAILURE",
    "0x117": "VIDEO_TDR_TIMEOUT_DETECTED",
    "0x119": "VIDEO_SCHEDULER_INTERNAL_ERROR",
    "0x124": "WHEA_UNCORRECTABLE_ERROR",
    "0x133": "DPC_WATCHDOG_VIOLATION",
    "0x139": "KERNEL_SECURITY_CHECK_FAILURE",
    "0x13A": "KERNEL_MODE_HEAP_CORRUPTION",
    "0x141": "VIDEO_ENGINE_TIMEOUT_DETECTED",
    "0x154": "UNEXPECTED_STORE_EXCEPTION",
    "0x193": "VIDEO_DXGKRNL_LIVEDUMP",
    "0x1D8": "LIVE_KERNEL_DUMP",
}


def _normalize_bugcheck_code(code: str) -> str:
    """Normalize a BugCheck hex string such as ``0x00000116`` to ``0x116``."""
    raw = (code or "").strip()
    if not raw:
        return ""
    token = re.split(r"[\s(]+", raw, maxsplit=1)[0].strip()
    if not token:
        return ""
    if token.lower().startswith("0x"):
        hex_part = token[2:]
    else:
        hex_part = token
    try:
        val = int(hex_part, 16)
    except ValueError:
        return token.upper()
    return f"0x{val:X}"


def decode_bugcheck(code: str) -> str:
    """Return the symbolic Windows stop-code name for a BugCheck hex code."""
    normalized = _normalize_bugcheck_code(code)
    if not normalized:
        return "Unknown Stop Code"
    if normalized in BUGCHECK_NAMES:
        return BUGCHECK_NAMES[normalized]
    return f"Unknown Stop Code ({normalized})"


def _wevtutil_exe() -> str:
    candidate = os.path.join(system32(), "wevtutil.exe")
    return candidate if os.path.isfile(candidate) else "wevtutil.exe"


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _format_event_timestamp(raw_iso: str) -> str:
    """Convert an ISO-8601 SystemTime string into ``YYYY-MM-DD HH:MM:SS``."""
    text = (raw_iso or "").strip()
    if not text:
        return ""
    # Trim fractional seconds beyond 6 digits and trailing Z for Python compatibility
    m = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", text)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    return text


def _iter_xml_events(xml_text: str) -> List[ET.Element]:
    """Parse concatenated ``<Event>`` blocks emitted by ``wevtutil /f:xml``."""
    cleaned = (xml_text or "").strip()
    if not cleaned:
        return []
    # Strip any XML declaration lines before wrapping
    cleaned = re.sub(r"<\?xml[^?]*\?>", "", cleaned).strip()
    if not cleaned:
        return []
    try:
        root = ET.fromstring(f"<Events>{cleaned}</Events>")
    except ET.ParseError as exc:
        logger.debug("Failed to parse wevtutil XML: %s", exc)
        return []
    return [el for el in root if _strip_ns(el.tag) == "Event"]


def _extract_event_fields(event_el: ET.Element) -> Tuple[str, str, int, Dict[str, str], List[str]]:
    """Extract (timestamp, provider_name, event_id, named_data, positional_data)."""
    timestamp = ""
    provider = ""
    event_id = 0
    named: Dict[str, str] = {}
    positional: List[str] = []

    for child in event_el:
        tag = _strip_ns(child.tag)
        if tag == "System":
            for sys_el in child:
                stag = _strip_ns(sys_el.tag)
                if stag == "Provider":
                    provider = sys_el.attrib.get("Name", "")
                elif stag == "EventID":
                    try:
                        event_id = int((sys_el.text or "").strip())
                    except ValueError:
                        event_id = 0
                elif stag == "TimeCreated":
                    timestamp = _format_event_timestamp(sys_el.attrib.get("SystemTime", ""))
        elif tag == "EventData":
            for data_el in child:
                if _strip_ns(data_el.tag) != "Data":
                    continue
                val = (data_el.text or "").strip()
                positional.append(val)
                name = data_el.attrib.get("Name")
                if name:
                    named[name] = val

    return timestamp, provider, event_id, named, positional


def parse_bugcheck_xml(xml_text: str) -> List[BugCheckEntry]:
    """Parse ``wevtutil qe System /f:xml`` output for WER BugCheck EventID 1001."""
    entries: List[BugCheckEntry] = []
    for ev in _iter_xml_events(xml_text):
        timestamp, _provider, event_id, named, positional = _extract_event_fields(ev)
        if event_id not in (0, 1001):
            continue

        param1 = named.get("param1") or (positional[0] if len(positional) > 0 else "")
        param2 = named.get("param2") or (positional[1] if len(positional) > 1 else "")
        if not param1 and not param2:
            continue

        code_match = re.match(r"^(0x[0-9a-fA-F]+)\s*(.*)$", param1.strip())
        if code_match:
            code_hex = _normalize_bugcheck_code(code_match.group(1))
            params = code_match.group(2).strip()
        else:
            code_hex = _normalize_bugcheck_code(param1)
            params = ""

        entries.append(
            BugCheckEntry(
                timestamp=timestamp,
                code_hex=code_hex or param1.strip(),
                stop_name=decode_bugcheck(code_hex),
                parameters=params,
                dump_file=param2.strip(),
            )
        )
    return entries


def parse_app_crashes_xml(xml_text: str) -> List[AppCrashEntry]:
    """Parse ``wevtutil qe Application /f:xml`` output for EventID 1000 / 1002."""
    # key: lowercased app basename -> [display_name, crashes, hangs, latest_ts]
    grouped: Dict[str, List[object]] = {}

    for ev in _iter_xml_events(xml_text):
        timestamp, provider, event_id, named, positional = _extract_event_fields(ev)
        if event_id not in (1000, 1002):
            continue

        raw_app = (
            named.get("AppName")
            or named.get("ApplicationName")
            or (positional[0] if positional else "")
        ).strip()
        if not raw_app:
            continue

        app_base = os.path.basename(raw_app.replace("/", "\\")) or raw_app
        key = app_base.lower()
        bucket = grouped.get(key)
        if bucket is None:
            bucket = [app_base, 0, 0, timestamp]
            grouped[key] = bucket

        if event_id == 1002 or provider == "Application Hang":
            bucket[2] = int(bucket[2]) + 1
        else:
            bucket[1] = int(bucket[1]) + 1

        if timestamp and timestamp > str(bucket[3]):
            bucket[3] = timestamp

    results = [
        AppCrashEntry(
            app_name=str(vals[0]),
            crashes=int(vals[1]),
            hangs=int(vals[2]),
            latest=str(vals[3]),
        )
        for vals in grouped.values()
    ]
    results.sort(key=lambda e: (-(e.crashes + e.hangs), e.app_name.lower()))
    return results


def scan_dump_files(system_root_path: Optional[str] = None) -> List[DumpFileEntry]:
    """Scan Minidump, MEMORY.DMP, and LiveKernelReports for ``.dmp`` files.

    Returns up to 100 newest dump files sorted by modification time descending.
    Missing directories and permission errors are handled gracefully.
    """
    root = system_root_path or system_root()
    candidates: List[Tuple[float, DumpFileEntry]] = []

    def _add_file(path: str, subsystem: str) -> None:
        try:
            st = os.stat(path)
        except OSError:
            return
        size_mb = round(st.st_size / (1024.0 * 1024.0), 2)
        modified = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        candidates.append(
            (
                st.st_mtime,
                DumpFileEntry(
                    name=os.path.basename(path),
                    subsystem=subsystem,
                    size_mb=size_mb,
                    modified=modified,
                    full_path=os.path.abspath(path),
                ),
            )
        )

    # 1. {root}\Minidump\*.dmp
    minidump_dir = os.path.join(root, "Minidump")
    try:
        if os.path.isdir(minidump_dir):
            with os.scandir(minidump_dir) as it:
                for entry in it:
                    try:
                        if entry.is_file() and entry.name.lower().endswith(".dmp"):
                            _add_file(entry.path, "Minidump")
                    except OSError:
                        logger.debug("scan_dump_files: OSError ignored", exc_info=True)
                        continue
    except (PermissionError, OSError) as exc:
        logger.debug("Skipping Minidump scan (%s): %s", minidump_dir, exc)

    # 2. {root}\MEMORY.DMP
    mem_dmp = os.path.join(root, "MEMORY.DMP")
    try:
        if os.path.isfile(mem_dmp):
            _add_file(mem_dmp, "Kernel Memory")
    except (PermissionError, OSError) as exc:
        logger.debug("Skipping MEMORY.DMP scan (%s): %s", mem_dmp, exc)

    # 3. {root}\LiveKernelReports\**\*.dmp
    lkr_dir = os.path.join(root, "LiveKernelReports")
    try:
        if os.path.isdir(lkr_dir):
            for dirpath, _dirnames, filenames in os.walk(lkr_dir, onerror=lambda _e: None):
                rel = os.path.relpath(dirpath, lkr_dir)
                sub = "LiveKernelReports" if rel in (".", "") else f"LiveKernelReports\\{rel}"
                for fname in filenames:
                    if fname.lower().endswith(".dmp"):
                        _add_file(os.path.join(dirpath, fname), sub)
    except (PermissionError, OSError) as exc:
        logger.debug("Skipping LiveKernelReports scan (%s): %s", lkr_dir, exc)

    candidates.sort(key=lambda pair: pair[0], reverse=True)
    return [entry for _mtime, entry in candidates[:MAX_DUMP_FILES]]


def _run_wevtutil(args: List[str], timeout: int = 20) -> Tuple[int, str, str]:
    """Run ``wevtutil.exe`` with ``CREATE_NO_WINDOW`` and safe UTF-8 decoding."""
    cmd = [_wevtutil_exe(), *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("wevtutil failed (%s): %s", cmd, exc)
        return -1, "", str(exc)


def query_bugchecks(days: int = 90) -> List[BugCheckEntry]:
    """Query System log for WER BugCheck (EventID 1001) entries within ``days``."""
    ms = max(1, int(days)) * 86_400_000
    xpath = (
        f"*[System[Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] "
        f"and EventID=1001 and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
    )
    rc, stdout, _stderr = _run_wevtutil(
        ["qe", "System", f"/q:{xpath}", "/c:30", "/rd:true", "/f:xml"]
    )
    if rc != 0 or not stdout.strip():
        return []
    return parse_bugcheck_xml(stdout)


def query_app_crashes(days: int = 14) -> List[AppCrashEntry]:
    """Query Application log for crashes (1000) and hangs (1002) within ``days``."""
    ms = max(1, int(days)) * 86_400_000
    xpath = (
        f"*[System[(Provider[@Name='Application Error'] or Provider[@Name='Application Hang']) "
        f"and (EventID=1000 or EventID=1002) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
    )
    rc, stdout, _stderr = _run_wevtutil(
        ["qe", "Application", f"/q:{xpath}", "/c:100", "/rd:true", "/f:xml"]
    )
    if rc != 0 or not stdout.strip():
        return []
    return parse_app_crashes_xml(stdout)


def collect_crash_forensics(
    is_cancelled: Callable[[], bool] = lambda: False,
    system_root_path: Optional[str] = None,
) -> CrashForensicsSnapshot:
    """Collect BugCheck history, crash dump files, and recent app crashes/hangs."""
    notes: List[str] = []
    if is_cancelled():
        return CrashForensicsSnapshot(notes=["Cancelled"])

    dumps = scan_dump_files(system_root_path=system_root_path)
    total_dump_mb = round(sum(d.size_mb for d in dumps), 2)
    if is_cancelled():
        return CrashForensicsSnapshot(dumps=dumps, total_dump_mb=total_dump_mb, notes=["Cancelled"])

    bugchecks = query_bugchecks(days=90)
    if is_cancelled():
        return CrashForensicsSnapshot(
            bugchecks=bugchecks,
            dumps=dumps,
            total_dump_mb=total_dump_mb,
            notes=["Cancelled"],
        )

    app_crashes = query_app_crashes(days=14)

    if bugchecks:
        notes.append(f"{len(bugchecks)} BugCheck event(s) recorded in the last 90 days.")
    if total_dump_mb >= 500.0:
        notes.append(f"Crash dump files occupy {total_dump_mb:.1f} MB on disk.")
    if app_crashes:
        total_events = sum(a.crashes + a.hangs for a in app_crashes)
        notes.append(f"{total_events} application crash/hang event(s) across {len(app_crashes)} app(s) in the last 14 days.")

    return CrashForensicsSnapshot(
        bugchecks=bugchecks,
        dumps=dumps,
        app_crashes=app_crashes,
        total_dump_mb=total_dump_mb,
        notes=notes,
    )


def clear_dump_files(paths: Sequence[str]) -> Tuple[int, float, List[str]]:
    """Safely delete crash dump files. Only regular files ending in ``.dmp`` are removed.

    Returns ``(deleted_count, freed_mb, errors)``.
    """
    deleted_count = 0
    freed_bytes = 0
    errors: List[str] = []

    for raw_path in paths:
        path = str(raw_path or "").strip()
        if not path:
            continue
        if not path.lower().endswith(".dmp"):
            errors.append(f"Refused non-.dmp path: {path}")
            continue
        if not os.path.isfile(path):
            errors.append(f"Not a regular file: {path}")
            continue
        try:
            size = os.path.getsize(path)
            os.remove(path)
            deleted_count += 1
            freed_bytes += size
        except (PermissionError, OSError) as exc:
            errors.append(f"{path}: {exc}")

    freed_mb = round(freed_bytes / (1024.0 * 1024.0), 2)
    return deleted_count, freed_mb, errors
