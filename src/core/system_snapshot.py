"""System Snapshot & Baseline Differential Engine ("Before & After").

Provides fast, lightweight system baseline capture and comparison across:
1. Windows Services (State, StartMode, BinaryPath)
2. Autostart Registry Entries (HKLM/HKCU Run and RunOnce)
3. Scheduled Tasks (State, Last Run, Next Run)
4. Kernel Drivers (Installed third-party driver packages)

Qt-free, headless, thread-safe, and fully testable.
"""
from __future__ import annotations

import csv
import io
import logging
import platform
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000

#: The four sections of a snapshot, in report order.
SECTIONS = ("services", "autostarts", "tasks", "drivers")


class SnapshotReadError(Exception):
    """A section could not be read. Never the same as "it is empty".

    ``pnputil /enum-drivers`` unelevated prints its help text and exits 0, and
    a failed ``sc.exe``/``schtasks.exe`` prints nothing: read as an empty
    list, either makes the next comparison report every driver, service or
    task as removed.
    """


@dataclass
class ServiceItem:
    name: str
    display_name: str
    state: str
    start_mode: str


@dataclass
class AutostartItem:
    hive: str
    path: str
    name: str
    command: str


@dataclass
class TaskItem:
    path: str
    state: str


@dataclass
class SystemSnapshot:
    label: str
    timestamp: str
    os_build: str
    computer_name: str
    services: Dict[str, Dict[str, str]] = field(default_factory=dict)
    autostarts: Dict[str, Dict[str, str]] = field(default_factory=dict)
    tasks: Dict[str, str] = field(default_factory=dict)
    drivers: List[str] = field(default_factory=list)
    #: section name -> why it could not be read. A section listed here holds
    #: nothing and is left out of every comparison.
    unread: Dict[str, str] = field(default_factory=dict)
    #: Taken elevated? None = not recorded (an older saved snapshot).
    elevated: Optional[bool] = None


#: Sections a standard user sees only part of. Measured 2026-12-06 (build
#: 26300): schtasks listed 281 tasks elevated and 204 unelevated, and sc.exe
#: hides services with restricted ACLs (e.g. ZTHELPER appears only elevated),
#: so comparing either section across elevation reports hidden entries as
#: added/removed.
PARTLY_VISIBLE_UNELEVATED = ("services", "tasks")


@dataclass
class SnapshotDiff:
    label_a: str
    label_b: str
    timestamp_a: str
    timestamp_b: str
    services_added: List[Dict[str, str]] = field(default_factory=list)
    services_removed: List[Dict[str, str]] = field(default_factory=list)
    services_modified: List[Dict[str, Any]] = field(default_factory=list)
    autostarts_added: List[Dict[str, str]] = field(default_factory=list)
    autostarts_removed: List[Dict[str, str]] = field(default_factory=list)
    autostarts_modified: List[Dict[str, Any]] = field(default_factory=list)
    tasks_added: List[str] = field(default_factory=list)
    tasks_removed: List[str] = field(default_factory=list)
    drivers_added: List[str] = field(default_factory=list)
    drivers_removed: List[str] = field(default_factory=list)
    #: section name -> why it was not compared (unread in A and/or B).
    not_compared: Dict[str, str] = field(default_factory=dict)

    @property
    def has_changes(self) -> bool:
        return any([
            self.services_added, self.services_removed, self.services_modified,
            self.autostarts_added, self.autostarts_removed, self.autostarts_modified,
            self.tasks_added, self.tasks_removed,
            self.drivers_added, self.drivers_removed,
        ])


# ---------------------------------------------------------------------------
# Capture Functions
# ---------------------------------------------------------------------------

def _run(args: List[str], timeout: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise SnapshotReadError(f"{args[0]} could not run: {e}") from e


def _refused(proc: subprocess.CompletedProcess, tool: str) -> SnapshotReadError:
    words = ((proc.stderr or "") + " " + (proc.stdout or "")).strip()
    return SnapshotReadError(f"{tool} exited {proc.returncode}: {words[:200]}")


def capture_services() -> Dict[str, Dict[str, str]]:
    """Capture all Windows services and their state via sc.exe.

    Raises SnapshotReadError when sc.exe fails or lists no service at all.
    """
    results: Dict[str, Dict[str, str]] = {}
    proc = _run(["sc.exe", "queryex", "type=", "service", "state=", "all"], 15)
    if proc.returncode != 0:
        raise _refused(proc, "sc.exe")
    current_name = ""
    current_display = ""
    current_state = ""

    for line in proc.stdout.splitlines():
        s = line.strip()
        if s.startswith("SERVICE_NAME:"):
            if current_name:
                results[current_name.lower()] = {
                    "name": current_name,
                    "display": current_display,
                    "state": current_state,
                }
            current_name = s.split(":", 1)[1].strip()
            current_display = ""
            current_state = ""
        elif s.startswith("DISPLAY_NAME:"):
            current_display = s.split(":", 1)[1].strip()
        elif s.startswith("STATE"):
            # e.g. STATE : 4 RUNNING
            parts = s.split(":", 1)[1].strip().split()
            if len(parts) >= 2:
                current_state = parts[1]

    if current_name:
        results[current_name.lower()] = {
            "name": current_name,
            "display": current_display,
            "state": current_state,
        }
    if not results:
        raise _refused(proc, "sc.exe")
    return results


def capture_autostarts() -> Dict[str, Dict[str, str]]:
    """Capture Run and RunOnce autostart keys in HKLM and HKCU.

    A key that does not exist holds nothing (RunOnce is usually absent). A
    key that was REFUSED raises SnapshotReadError: its entries are unknown.
    """
    results: Dict[str, Dict[str, str]] = {}
    import winreg

    targets = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
    ]

    for hkey, subkey, hive in targets:
        try:
            with winreg.OpenKey(hkey, subkey, 0, winreg.KEY_READ) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                        key_id = f"{hive}\\{subkey}\\{name}".lower()
                        results[key_id] = {
                            "hive": hive,
                            "path": subkey,
                            "name": name,
                            "command": str(val),
                        }
                        i += 1
                    except OSError as e:
                        logger.debug("End of registry enum at %s index %d: %s", subkey, i, e)
                        break
        except FileNotFoundError:
            logger.debug("%s\\%s absent: no entries", hive, subkey)
            continue
        except OSError as e:
            raise SnapshotReadError(
                f"{hive}\\{subkey} could not be read: {e}") from e

    return results


def capture_scheduled_tasks() -> Dict[str, str]:
    """Capture scheduled tasks state via schtasks /query /fo csv.

    Raises SnapshotReadError when schtasks fails or lists no task at all
    (every Windows install has dozens).
    """
    results: Dict[str, str] = {}
    proc = _run(["schtasks.exe", "/Query", "/FO", "CSV", "/NH"], 20)
    if proc.returncode != 0:
        raise _refused(proc, "schtasks.exe")
    reader = csv.reader(io.StringIO(proc.stdout))
    for row in reader:
        if row and len(row) >= 3:
            task_name = row[0].strip()
            state = row[2].strip() if len(row) > 2 else "Unknown"
            if task_name:
                results[task_name.lower()] = state
    if not results:
        raise _refused(proc, "schtasks.exe")
    return results


def capture_drivers() -> List[str]:
    """Capture third-party driver packages via pnputil.

    Unelevated, ``pnputil /enum-drivers`` prints its HELP TEXT and exits 0, so
    an output with no ``Published Name:`` record is a refusal
    (SnapshotReadError), never "no drivers".
    """
    results: List[str] = []
    proc = _run(["pnputil.exe", "/enum-drivers"], 20)
    for line in proc.stdout.splitlines():
        s = line.strip()
        if s.startswith("Published Name:") or s.startswith("Nume publicat:"):
            name = s.split(":", 1)[1].strip()
            if name:
                results.append(name.lower())
    if not results:
        if proc.returncode == 0:
            raise SnapshotReadError(
                "pnputil listed no driver package (it needs administrator "
                "rights to enumerate drivers)")
        raise _refused(proc, "pnputil.exe")
    return sorted(set(results))


_CAPTURES = {
    "services": capture_services,
    "autostarts": capture_autostarts,
    "tasks": capture_scheduled_tasks,
    "drivers": capture_drivers,
}


def take_snapshot(label: str = "System Baseline") -> SystemSnapshot:
    """Take a full machine state snapshot.

    A section that could not be read is left empty and named in ``unread``
    with the reason; the other sections are still captured.
    """
    snap = SystemSnapshot(
        label=label or f"Snapshot_{datetime.now().strftime('%Y-%m-%d %H:%M')}",
        timestamp=datetime.now().isoformat(),
        os_build=platform.version(),
        computer_name=platform.node(),
        elevated=_is_elevated(),
    )
    for section, capture in _CAPTURES.items():
        try:
            setattr(snap, section, capture())
        except SnapshotReadError as e:
            logger.warning("snapshot %s not read: %s", section, e)
            snap.unread[section] = str(e)
        except Exception as e:  # an unexpected failure is unread too, never empty
            logger.exception("snapshot %s failed", section)
            snap.unread[section] = f"{type(e).__name__}: {e}"
    return snap


def _is_elevated() -> Optional[bool]:
    try:
        from core.admin_utils import is_admin
        return bool(is_admin())
    except Exception:
        logger.warning("could not tell whether the snapshot is elevated", exc_info=True)
        return None


def _not_compared(snap_a: SystemSnapshot, snap_b: SystemSnapshot) -> Dict[str, str]:
    out: Dict[str, str] = {}
    mixed = (snap_a.elevated is not None and snap_b.elevated is not None
             and snap_a.elevated != snap_b.elevated)
    for section in SECTIONS:
        why = []
        if mixed and section in PARTLY_VISIBLE_UNELEVATED:
            plain = "A" if not snap_a.elevated else "B"
            why.append(f"snapshot {plain} was taken without administrator rights, "
                       f"which sees only part of the {section}")
        if section in (snap_a.unread or {}):
            why.append(f"not read in A ({snap_a.unread[section]})")
        if section in (snap_b.unread or {}):
            why.append(f"not read in B ({snap_b.unread[section]})")
        if why:
            out[section] = "; ".join(why)
    return out


# ---------------------------------------------------------------------------
# Comparison Engine
# ---------------------------------------------------------------------------

def compare_snapshots(snap_a: SystemSnapshot, snap_b: SystemSnapshot) -> SnapshotDiff:
    """Compare baseline Snapshot A against Snapshot B and compute the delta."""
    diff = SnapshotDiff(
        label_a=snap_a.label,
        label_b=snap_b.label,
        timestamp_a=snap_a.timestamp,
        timestamp_b=snap_b.timestamp,
    )
    diff.not_compared = _not_compared(snap_a, snap_b)
    skip = diff.not_compared

    # 1. Compare Services
    keys_a = set(snap_a.services.keys()) if "services" not in skip else set()
    keys_b = set(snap_b.services.keys()) if "services" not in skip else set()

    for k in (keys_b - keys_a):
        diff.services_added.append(snap_b.services[k])

    for k in (keys_a - keys_b):
        diff.services_removed.append(snap_a.services[k])

    for k in (keys_a & keys_b):
        svc_a = snap_a.services[k]
        svc_b = snap_b.services[k]
        if svc_a.get("state") != svc_b.get("state"):
            diff.services_modified.append({
                "name": svc_b.get("name", k),
                "display": svc_b.get("display", ""),
                "old_state": svc_a.get("state", ""),
                "new_state": svc_b.get("state", ""),
            })

    # 2. Compare Autostarts
    auto_a = set(snap_a.autostarts.keys()) if "autostarts" not in skip else set()
    auto_b = set(snap_b.autostarts.keys()) if "autostarts" not in skip else set()

    for k in (auto_b - auto_a):
        diff.autostarts_added.append(snap_b.autostarts[k])

    for k in (auto_a - auto_b):
        diff.autostarts_removed.append(snap_a.autostarts[k])

    for k in (auto_a & auto_b):
        cmd_a = snap_a.autostarts[k].get("command", "")
        cmd_b = snap_b.autostarts[k].get("command", "")
        if cmd_a != cmd_b:
            diff.autostarts_modified.append({
                "name": snap_b.autostarts[k].get("name", ""),
                "path": snap_b.autostarts[k].get("path", ""),
                "old_cmd": cmd_a,
                "new_cmd": cmd_b,
            })

    # 3. Compare Tasks
    task_a = set(snap_a.tasks.keys()) if "tasks" not in skip else set()
    task_b = set(snap_b.tasks.keys()) if "tasks" not in skip else set()
    diff.tasks_added = sorted(list(task_b - task_a))
    diff.tasks_removed = sorted(list(task_a - task_b))

    # 4. Compare Drivers
    drv_a = set(snap_a.drivers) if "drivers" not in skip else set()
    drv_b = set(snap_b.drivers) if "drivers" not in skip else set()
    diff.drivers_added = sorted(list(drv_b - drv_a))
    diff.drivers_removed = sorted(list(drv_a - drv_b))

    return diff


def format_diff_markdown(diff: SnapshotDiff) -> str:
    """Format a SnapshotDiff into a clean GitHub-style Markdown report."""
    lines = [
        "# System Baseline Differential Report",
        f"**Baseline (A):** {diff.label_a} ({diff.timestamp_a})",
        f"**Comparison (B):** {diff.label_b} ({diff.timestamp_b})",
        "",
    ]

    if diff.not_compared:
        lines.append("> [!WARNING] Some sections were NOT compared, so their "
                     "changes are unknown:")
        for section in SECTIONS:
            if section in diff.not_compared:
                lines.append(f"> - **{section}**: {diff.not_compared[section]}")
        lines.append("")

    if not diff.has_changes:
        if diff.not_compared:
            lines.append("No changes in the sections that were compared.")
        else:
            lines.append("> [!NOTE] Zero changes detected between the two system snapshots.")
        return "\n".join(lines)

    # Services
    lines.append("## 1. Services Changes")
    if diff.services_added:
        lines.append(f"### Added Services ({len(diff.services_added)}):")
        for s in diff.services_added:
            lines.append(f"- **{s.get('name')}** ({s.get('display')}): State `{s.get('state')}`")
    if diff.services_removed:
        lines.append(f"### Removed Services ({len(diff.services_removed)}):")
        for s in diff.services_removed:
            lines.append(f"- **{s.get('name')}** ({s.get('display')})")
    if diff.services_modified:
        lines.append(f"### State Changes ({len(diff.services_modified)}):")
        for s in diff.services_modified:
            lines.append(f"- **{s.get('name')}**: `{s.get('old_state')}` ➔ `{s.get('new_state')}`")
    if not (diff.services_added or diff.services_removed or diff.services_modified):
        lines.append("No service changes.")

    # Autostarts
    lines.append("")
    lines.append("## 2. Autostart Entries (Run/RunOnce)")
    if diff.autostarts_added:
        lines.append(f"### Added Autostart Entries ({len(diff.autostarts_added)}):")
        for a in diff.autostarts_added:
            lines.append(f"- **{a.get('name')}** ({a.get('hive')}\\{a.get('path')}): `{a.get('command')}`")
    if diff.autostarts_removed:
        lines.append(f"### Removed Autostart Entries ({len(diff.autostarts_removed)}):")
        for a in diff.autostarts_removed:
            lines.append(f"- **{a.get('name')}**")
    if diff.autostarts_modified:
        lines.append(f"### Changed Commands ({len(diff.autostarts_modified)}):")
        for a in diff.autostarts_modified:
            lines.append(f"- **{a.get('name')}** ({a.get('path')}): "
                         f"`{a.get('old_cmd')}` ➔ `{a.get('new_cmd')}`")
    if not (diff.autostarts_added or diff.autostarts_removed
            or diff.autostarts_modified):
        lines.append("No autostart changes.")

    # Tasks
    lines.append("")
    lines.append("## 3. Scheduled Tasks")
    if diff.tasks_added:
        lines.append(f"### Added Tasks ({len(diff.tasks_added)}):")
        for t in diff.tasks_added:
            lines.append(f"- `{t}`")
    if diff.tasks_removed:
        lines.append(f"### Removed Tasks ({len(diff.tasks_removed)}):")
        for t in diff.tasks_removed:
            lines.append(f"- `{t}`")
    if not (diff.tasks_added or diff.tasks_removed):
        lines.append("No scheduled task changes.")

    # Drivers
    lines.append("")
    lines.append("## 4. Driver Packages")
    if diff.drivers_added:
        lines.append(f"### Added Driver Packages ({len(diff.drivers_added)}):")
        for d in diff.drivers_added:
            lines.append(f"- `{d}`")
    if diff.drivers_removed:
        lines.append(f"### Removed Driver Packages ({len(diff.drivers_removed)}):")
        for d in diff.drivers_removed:
            lines.append(f"- `{d}`")
    if not (diff.drivers_added or diff.drivers_removed):
        lines.append("No driver package changes.")

    return "\n".join(lines)
