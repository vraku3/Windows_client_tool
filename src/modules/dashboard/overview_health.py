"""What the Overview's "Needs attention" panel is made of. No Qt in here.

Every check returns findings, and a check that could not look says so with an
"unknown" finding instead of returning nothing: an empty list must mean "looked,
found nothing", never "was refused" -- the rule Security Dashboard and the Tweak
System hold too.
"""
import logging
import os
import subprocess
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, List, Optional

logger = logging.getLogger(__name__)

CRITICAL, WARNING, INFO, UNKNOWN = "critical", "warning", "info", "unknown"
_ORDER = {CRITICAL: 0, WARNING: 1, INFO: 2, UNKNOWN: 3}

#: Days of uptime after which a reboot is worth suggesting.
LONG_UPTIME_DAYS = 14
#: Free space below which a volume is a warning / critical.
DISK_WARN_PCT, DISK_CRIT_PCT = 15.0, 5.0
MEMORY_WARN_PCT, MEMORY_CRIT_PCT = 85.0, 95.0


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    detail: str = ""
    #: Sidebar / tab name to jump to for the fix, "" for none.
    action_module: str = ""
    action_label: str = ""


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: _ORDER.get(f.severity, 9))


# ---- pure judgements (unit-testable with plain numbers) -------------------

def judge_disk(mount: str, free: int, total: int) -> Optional[Finding]:
    if total <= 0:
        return None
    pct = free * 100.0 / total
    if pct >= DISK_WARN_PCT:
        return None
    level = CRITICAL if pct < DISK_CRIT_PCT else WARNING
    return Finding(level, f"{mount} is nearly full",
                   f"{pct:.1f}% free ({format_size(free)} of {format_size(total)})",
                   "Cleanup", "Open Cleanup")


def judge_memory(percent: float, used: int, total: int) -> Optional[Finding]:
    if percent < MEMORY_WARN_PCT:
        return None
    level = CRITICAL if percent >= MEMORY_CRIT_PCT else WARNING
    return Finding(level, "Memory is under pressure",
                   f"{percent:.0f}% in use ({format_size(used)} of {format_size(total)})",
                   "Dashboard", "See top processes")


def judge_commit(percent: float, used: int, total: int) -> Optional[Finding]:
    """The page file is what a commit limit hit runs out of."""
    if total <= 0 or percent < MEMORY_WARN_PCT:
        return None
    return Finding(WARNING, "Commit charge is close to its limit",
                   f"{percent:.0f}% of RAM + page file committed "
                   f"({format_size(used)} of {format_size(total)}); "
                   "allocations start failing at 100%")


HANDLE_LEAK_COUNT = 20_000


def judge_handles(rows) -> List[Finding]:
    """Processes holding an unusual number of handles: the classic leak signal.

    `rows` is (name, pid, handle_count). A few legitimate processes (System,
    a browser with many tabs) sit high, so this is a warning to look, and it
    names the process so the look takes seconds."""
    hot = sorted((r for r in rows if r[2] >= HANDLE_LEAK_COUNT and r[1] > 4),
                 key=lambda r: r[2], reverse=True)
    return [Finding(WARNING, f"{name} holds {count:,} handles",
                    f"PID {pid}. Past {HANDLE_LEAK_COUNT:,} usually means a handle leak; "
                    "it will eventually fail to open files or sockets",
                    "Dashboard", "See processes")
            for name, pid, count in hot[:3]]


def judge_pagefile(total_bytes: int) -> Optional[Finding]:
    if total_bytes > 0:
        return None
    return Finding(INFO, "No page file is configured",
                   "Without one, an application that commits more than physical RAM "
                   "is killed, and crash dumps cannot be written")


def read_handle_counts():
    """(name, pid, handles) for every process that would tell us, or None.

    Uses a single ``NtQuerySystemInformation(SystemProcessInformation)`` call
    via ``core.procengine.ntquery`` (~3 ms regardless of elevation). Using
    ``psutil.process_iter`` unelevated makes psutil fall back to a full system
    query once per access-denied system PID (~160x), costing >1 s and stalling
    the UI thread during first paint.
    """
    try:
        from core.procengine import ntquery
        procs = ntquery.system_processes()
        return [(p.name or "?", p.pid, p.handles) for p in procs if p.handles]
    except Exception as e:
        logger.debug("ntquery handle counts unavailable, falling back to psutil: %s", e)
    import psutil
    rows = []
    try:
        for proc in psutil.process_iter(["name", "pid", "num_handles"]):
            count = proc.info.get("num_handles")
            if count:
                rows.append((proc.info.get("name") or "?", proc.info["pid"], count))
    except psutil.Error as e:
        logger.warning("handle counts unreadable: %s", e)
        return None
    return rows


def judge_uptime(seconds: float) -> Optional[Finding]:
    days = seconds / 86400
    if days < LONG_UPTIME_DAYS:
        return None
    return Finding(INFO, f"Up for {days:.0f} days without a restart",
                   "Updates, drivers and leaked memory pile up over long uptimes")


def judge_shutdowns(count: Optional[int], days: int = 7) -> Optional[Finding]:
    if count is None:
        return Finding(UNKNOWN, "Could not read the System event log",
                       "Unexpected shutdowns and bugchecks were not checked")
    if count == 0:
        return None
    return Finding(WARNING if count < 3 else CRITICAL,
                   f"{count} unexpected shutdown(s) in {days} days",
                   "Blue screens, power losses and forced power-offs; see System Report for each one",
                   "Diagnose", "Open Event Viewer")


def judge_thermals(alerts) -> List[Finding]:
    """One finding per key temperature at/over its limit: a drive's own
    published warning/critical, else Ryzen's 95 C Tctl throttle point and
    RDNA3's hot-spot limit (`view.DEFAULT_LIMITS`). Silence when everything is
    under -- the Thermals tab shows the readings themselves."""
    out = []
    for severity, label, value, limit in alerts or []:
        out.append(Finding(CRITICAL if severity == "critical" else WARNING,
                           f"{label} at {value:.0f} °C",
                           f"{'Critical' if severity == 'critical' else 'Warning'} limit {limit:.0f} °C",
                           "Thermal Control", "Open Thermal Control"))
    return out


def thermal_alerts() -> list:
    """Alerts from Thermal Control's running service; never opens the hardware."""
    try:
        from modules.thermal_control.engine import gpu_kmt, view
        from modules.thermal_control.thermal_service import ThermalService
        service = ThermalService.instance
        return view.thermal_alerts(service.read_now() if service else gpu_kmt.read_gpus())
    except Exception as e:  # the thermal stack must never take the Overview down
        logger.warning("thermal alerts unavailable: %s", e)
        return []


def judge_drivers(count: Optional[int]) -> Optional[Finding]:
    if not count:      # None = not scanned yet: nothing to say, not "fine"
        return None
    return Finding(WARNING, f"{count} driver(s) need attention",
                   "Error code set, or not signed", "Driver Manager", "Open Drivers")


def judge_patch(status, now=None) -> List[Finding]:
    """Patch compliance from Windows Update's own OS-update history.

    `status` is modules.updates.patch_status.PatchStatus, or None when the
    history was refused -- refusal is UNKNOWN, never "up to date".
    """
    from datetime import datetime, timezone
    from modules.updates import patch_status as ps

    if status is None:
        return [Finding(UNKNOWN, "Could not check patch compliance",
                        "Windows Update history was refused; open Updates for details.",
                        "Updates", "Open Updates")]
    found: List[Finding] = []
    now = now or datetime.now(timezone.utc)
    last = status.last_security
    if last is None:
        found.append(Finding(WARNING, "No OS security update in Windows Update history",
                             f"{status.entries_read} install record(s) read; none is a monthly security update.",
                             "Updates", "Open Updates"))
    else:
        days = max(0, (now - last.when).days)
        kb = ps.kb_of(last.title)
        when = last.when.astimezone().strftime("%Y-%m-%d")
        if days > ps.STALE_SECURITY_DAYS:
            found.append(Finding(
                WARNING, f"Last OS security update was {days} days ago",
                f"{kb or 'Unknown KB'} installed {when}; a monthly cycle may have been missed.",
                "Updates", "Open Updates"))
        else:
            found.append(Finding(
                INFO, f"OS security update {days} day(s) old",
                f"{kb or 'Unknown KB'} installed {when}.", "Updates", "Open Updates"))
    if status.unresolved_failures:
        latest = status.unresolved_failures[0]
        found.append(Finding(
            WARNING, f"{len(status.unresolved_failures)} Windows Update failure(s) unresolved",
            f"Latest: {latest.title} (result {latest.result_code}"
            + (f", HRESULT 0x{latest.hresult:08X}" if latest.hresult else "") + ").",
            "Updates", "Open Updates"))
    return found


def _read_patch_status():
    from modules.updates.patch_status import read_patch_status
    return read_patch_status()


def format_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


# ---- readers ---------------------------------------------------------------

#: The action a "restart pending" finding's button asks for -- not a module.
RESTART_ACTION = "__restart_windows__"


def pending_reboot_reasons() -> Optional[List[str]]:
    """What NEEDS a restart, or None if that could not be read.

    Queued deletions of updater leftovers are not a reason: OneDrive and
    Edge queue them after every boot, which is how this said "a restart is
    pending" every time the app started (core/pending_reboot.py)."""
    from core.pending_reboot import check
    state = check()
    if state.unreadable and not state.reasons:
        return None
    return state.reasons


def judge_reboot(reasons: Optional[List[str]]) -> Optional[Finding]:
    if reasons is None:
        return Finding(UNKNOWN, "Could not check for a pending restart")
    if not reasons:
        return None
    return Finding(WARNING, "A restart is pending",
                   "Waiting on: " + ", ".join(reasons),
                   action_module=RESTART_ACTION, action_label="Restart now…")


def unexpected_shutdown_count(days: int = 7) -> Optional[int]:
    """Unexpected shutdowns and blue screens in the last `days`, as INCIDENTS.

    It used to count raw Kernel-Power 41 / EventLog 6008 / BugCheck 1001
    events, but one bad shutdown logs two or three of them at the next boot:
    measured here, 7 events in 30 days were 4 incidents, so two real
    shutdowns read as four and tipped this into CRITICAL. None = unreadable.
    """
    from core.stability import read_incidents
    incidents, _reason = read_incidents(days)
    return None if incidents is None else len(incidents)


def check_game_mode() -> list[Finding]:
    """Check if Game Mode is ON and report it as a finding."""
    from modules.game_mode.engine.journal import Journal

    journal = Journal()
    if not journal.load():
        return []
    if journal.data.get("corrupt"):
        return [Finding(CRITICAL,
                        "Game Mode journal is unreadable -- recovery may be needed",
                        "Open Game Mode to review recovery warnings.",
                        action_module="Game Mode", action_label="Open Game Mode")]

    started = journal.data.get("started", 0)
    if not started:
        return [Finding(WARNING, "Game Mode is ON",
                        "Session journal exists but has no start time",
                        action_module="Game Mode", action_label="Open Game Mode")]

    hours = (time.time() - started) / 3600
    if hours > 6:
        return [Finding(WARNING, f"Game Mode ON for {hours:.1f} hours",
                        "Updates, maintenance and updaters remain paused. Consider turning it off.",
                        action_module="Game Mode", action_label="Open Game Mode")]
    return [Finding(INFO, f"Game Mode is ON ({hours:.1f}h)",
                    "Maintenance is paused while gaming.",
                    action_module="Game Mode", action_label="Open Game Mode")]


# ---- assembly ---------------------------------------------------------------

def collect_findings(driver_problems: Optional[int] = None,
                     shutdown_counter: Callable = unexpected_shutdown_count,
                     reboot_reader: Callable = pending_reboot_reasons,
                     thermal_reader: Callable = thermal_alerts,
                     patch_reader: Callable = _read_patch_status) -> List[Finding]:
    """Everything that needs attention, worst first. Run on a worker thread."""
    import psutil
    found: List[Optional[Finding]] = []
    for part in psutil.disk_partitions(all=False):
        if not part.fstype or "cdrom" in part.opts:
            continue
        try:
            u = psutil.disk_usage(part.mountpoint)
        except OSError as e:
            logger.warning("disk_usage %s: %s", part.mountpoint, e)
            continue
        found.append(judge_disk(part.mountpoint.rstrip("\\"), u.free, u.total))
    vm = psutil.virtual_memory()
    found.append(judge_memory(vm.percent, vm.used, vm.total))
    try:
        sw = psutil.swap_memory()
        found.append(judge_commit(sw.percent, sw.used, sw.total))
        found.append(judge_pagefile(sw.total))
    except Exception:
        logger.warning("swap_memory unreadable", exc_info=True)
    found.append(judge_uptime(time.time() - psutil.boot_time()))
    handle_rows = read_handle_counts()
    if handle_rows is None:
        found.append(Finding(UNKNOWN, "Could not read process handle counts"))
    else:
        found.extend(judge_handles(handle_rows))
    found.append(judge_reboot(reboot_reader()))
    found.append(judge_shutdowns(shutdown_counter()))
    found.append(judge_drivers(driver_problems))
    found.extend(judge_thermals(thermal_reader()))
    found.extend(check_game_mode())
    try:
        answer = patch_reader()
        found.extend(judge_patch(answer[0] if isinstance(answer, tuple) else answer))
    except Exception as e:   # one refused read must not empty the whole panel
        logger.warning("patch compliance read failed: %s", e)
        found.append(Finding(UNKNOWN, "Could not check patch compliance", str(e)[:200],
                             "Updates", "Open Updates"))
    return sort_findings([f for f in found if f is not None])


def summary_text(host: str, os_name: str, cpu: str, uptime: str,
                 findings: List[Finding], lines: List[str]) -> str:
    """A plain-text snapshot for pasting into a ticket."""
    out = [f"{host} - {os_name}", f"CPU: {cpu}", f"Uptime: {uptime}", *lines, ""]
    if findings:
        out.append("Needs attention:")
        out += [f"  [{f.severity}] {f.title}" + (f" - {f.detail}" if f.detail else "")
                for f in findings]
    else:
        out.append("Nothing needs attention.")
    return "\n".join(out)


class History:
    """The last N readings of one metric, for a sparkline."""

    def __init__(self, size: int = 60) -> None:
        self._values: Deque[float] = deque(maxlen=size)

    def add(self, value: float) -> None:
        self._values.append(float(value))

    def values(self) -> List[float]:
        return list(self._values)


#: Built-in Windows tools an admin reaches for first, as (label, argv, tip).
#: Launched, never wrapped: each is Microsoft's own console and needs nothing
#: from this app. None of them changes anything by opening.
QUICK_TOOLS = (
    ("Task Manager", ["taskmgr.exe"], "Windows' own process list"),
    ("Resource Monitor", ["resmon.exe"], "Per-process disk, network and memory detail"),
    ("Event Viewer", ["eventvwr.msc"], "System and Application event logs"),
    ("Services", ["services.msc"], "Start, stop and configure services"),
    ("Device Manager", ["devmgmt.msc"], "Drivers and problem devices"),
    ("Disk Management", ["diskmgmt.msc"], "Volumes, partitions and initialisation"),
    ("Reliability", ["perfmon.exe", "/rel"], "Stability history: crashes and installs by day"),
    ("System Info", ["msinfo32.exe"], "Full hardware and software inventory"),
)


def launch_tool(argv) -> Optional[str]:
    """Start one of QUICK_TOOLS. Returns an error message, or None on success."""
    try:
        if argv[0].endswith(".msc"):
            os.startfile(argv[0])                      # .msc has no exe of its own
        else:
            subprocess.Popen(argv, creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
    except OSError as e:
        logger.warning("could not start %s: %s", argv, e)
        return f"Could not start {argv[0]}: {e}"
    return None


def network_summary():
    """Up, non-loopback adapters as (name, ipv4 or '', speed Mbit/s), or None."""
    import socket
    import psutil
    try:
        addrs, stats = psutil.net_if_addrs(), psutil.net_if_stats()
    except OSError as e:
        logger.warning("network adapters unreadable: %s", e)
        return None
    rows = []
    for name, st in stats.items():
        if not st.isup or "loopback" in name.lower():
            continue
        ipv4 = next((a.address for a in addrs.get(name, [])
                     if a.family == socket.AF_INET), "")
        if ipv4.startswith("169.254."):          # self-assigned: no real address
            ipv4 = ""
        rows.append((name, ipv4, st.speed))
    return sorted(rows, key=lambda r: (not r[1], r[0]))


def identity_lines():
    """Who and where this session is: account, domain or workgroup, elevation."""
    import ctypes
    import getpass
    domain = os.environ.get("USERDOMAIN", "")
    host = os.environ.get("COMPUTERNAME", "")
    joined = "workgroup / local account" if domain.lower() == host.lower() else f"domain {domain}"
    try:
        elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (OSError, AttributeError):
        elevated = False
    return [f"User: {getpass.getuser()}  ({joined})",
            "Elevated: " + ("yes" if elevated else "no")]


def self_usage(process=None) -> str:
    """This app's own footprint, so a monitoring tool can be held to its own
    standard: "WinClientTool: 212 MB, 0.4% CPU, 61 threads, 540 handles".

    CPU is the share of the WHOLE machine (process CPU / logical CPUs), which is
    what Task Manager shows and what "is this tool heavy" actually asks.
    """
    import psutil
    try:
        proc = process or _own_process()
        with proc.oneshot():
            rss = proc.memory_info().rss
            threads = proc.num_threads()
            handles = proc.num_handles()
            cpu = proc.cpu_percent(interval=None) / (psutil.cpu_count(logical=True) or 1)
        return (f"{proc.name()}: {format_size(rss)}, {cpu:.1f}% CPU, "
                f"{threads} threads, {handles:,} handles")
    except psutil.Error as e:
        logger.warning("own process unreadable: %s", e)
        return "this app's own usage could not be read"


_OWN = None


def _own_process():
    """One Process object for the app's lifetime: cpu_percent is a delta from
    the previous call ON THE SAME OBJECT, so a fresh one each tick reads 0."""
    global _OWN
    if _OWN is None:
        import psutil
        _OWN = psutil.Process()
        _OWN.cpu_percent(interval=None)
    return _OWN


def heat_level(pct: float) -> str:
    """'ok' / 'warn' / 'hot' -- one place decides where the colours change."""
    if pct >= 90:
        return "hot"
    if pct >= 70:
        return "warn"
    return "ok"
