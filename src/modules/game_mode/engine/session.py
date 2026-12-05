"""Game Mode on and off. Qt-free; every Windows call goes through `system`.

ON, in this order, each step journaled before it is made:
  1. the power plan the CPU wants for games (see `recommended_plan`),
  2. Windows' own Game Mode setting on,
  3. the AMD 3D V-Cache optimizer service started, if it is stopped,
  4. the ticked background services STOPPED (start types never touched),
  5. the ticked background apps closed (politely, then ended),
  6. the apps left open lowered to Below Normal priority.
OFF walks the journal backwards and puts each thing back exactly as it was,
then reads it back. "Back" means the recorded BEFORE state, nothing else: a
service that was already stopped is not started, an app that is already
running again is not opened twice, a priority someone changed since is left
alone.
"""
from __future__ import annotations

import logging
import os
import re
import time
import threading
from core.operation_lock import OperationBusy, operation_lock
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from . import catalog, session_history
from .journal import Journal
from .preflight import PreflightItem as PreflightItem, preflight as preflight
from .system import BELOW_NORMAL, NORMAL, PRIORITY_NAMES, Proc, split_command_line

logger = logging.getLogger(__name__)

OPERATION_LOCK = threading.Lock()
LONG_SESSION_S = 6 * 3600

BALANCED = "381b4222-f694-41f0-9685-ff5bb260df2e"
HIGH_PERFORMANCE = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
GAMEBAR_KEY = r"Software\Microsoft\GameBar"
MAINTENANCE_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance"
THEMES_KEY = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
REG_SZ = 1
REG_DWORD = 4

OK, INFO, WARN, BAD = "ok", "info", "warn", "bad"

#: Dual-CCD Ryzen with 3D V-Cache on ONE of the two CCDs. AMD's guidance for
#: these is the Balanced plan, so Windows can park the cores without the cache
#: while a game runs; High/Ultimate Performance keep every core awake and
#: let the game land on the wrong CCD. Single-CCD X3D parts (Ryzen 7) are not
#: affected.
_DUAL_CCD_X3D = re.compile(r"Ryzen 9\s+\d{4}X3D", re.IGNORECASE)

_COMMON_GAME_EXES = {
    "wow.exe", "wowclassic.exe", "wowt.exe", "wowb.exe",
    "diablo iv.exe", "overwatch.exe", "starcraft.exe",
    "cs2.exe", "dota2.exe", "valorant-win64-shipping.exe",
    "league of legends.exe", "fortniteclient-win64-shipping.exe",
    "gta5.exe", "cyberpunk2077.exe", "eldenring.exe",
    "bg3.exe", "baldursgate3.exe", "r5apex.exe"
}


def detect_running_game(system, explicit_binding: str = "") -> str:
    """Return explicit_binding if provided, else scan running processes for any recognized game exe."""
    if explicit_binding:
        return explicit_binding
    procs = getattr(system, "processes", lambda: [])()
    for p in procs:
        pname = getattr(p, "name", "").casefold()
        if pname in _COMMON_GAME_EXES:
            try:
                path, _cmd, _elev = system.details(p.pid)
                return path or p.name
            except Exception:
                logger.debug("detect_running_game: falling back after an error", exc_info=True)
                return p.name
    return ""


Log = Callable[[str, str], None]


def dual_ccd_x3d(cpu: str) -> bool:
    return bool(_DUAL_CCD_X3D.search(cpu or ""))


def recommended_plan(cpu: str, plans: Dict[str, str], vcache_installed: bool
                     ) -> Tuple[Optional[str], str]:
    """(plan guid or None, why)."""
    if dual_ccd_x3d(cpu) and vcache_installed:
        if BALANCED in plans:
            return BALANCED, (f"{cpu.strip()} has 3D V-Cache on one of its two CCDs; AMD's "
                              "optimizer needs the Balanced plan to keep games on that CCD")
        return None, "Balanced plan not found -- the V-Cache optimizer needs it"
    ultimate = [g for g, n in plans.items() if "ultimate" in n.lower()]
    if ultimate:
        return ultimate[0], "Ultimate Performance keeps every core at full clock"
    if HIGH_PERFORMANCE in plans:
        return HIGH_PERFORMANCE, "High performance keeps the cores at full clock"
    return None, "no performance plan on this PC"


_FLAGS = ("plan", "gamebar", "vcache", "lower", "tasks", "maintenance", "visuals", "explorer")

#: How many times `enforce` stops a service Windows keeps restarting before it
#: leaves it running -- past that, something genuinely needs it.
MAX_RESTOPS = 3


@dataclass
class Choices:
    plan: bool = True
    gamebar: bool = True
    vcache: bool = True
    services: Set[str] = field(default_factory=lambda: {s.name for s in catalog.SERVICES
                                                         if s.default})
    close: Set[str] = field(default_factory=lambda: {a.exe for a in catalog.APPS if a.close})
    lower: bool = True
    #: Pause the updater/maintenance scheduled tasks in `catalog.TASKS`.
    tasks: bool = True
    #: Catalog patterns selected individually, like services and apps.
    paused_tasks: Set[str] = field(default_factory=lambda: {t.pattern for t in catalog.TASKS
                                                             if t.level == catalog.REC})
    #: Pause Windows' Automatic Maintenance (one HKLM value).
    maintenance: bool = True
    #: Transparency and window animations off.
    visuals: bool = False
    #: Restart Explorer at the end of ON: a fresh shell, without the handles
    #: a long-running one accumulates (11,273 here). Open folder windows close.
    explorer: bool = False
    #: REC or MAX while the ticks are exactly a preset's -- then they are
    #: recomputed from the catalog every time, so an app or service added to
    #: the catalog later is included without pressing the button again.
    #: "custom" once anything is ticked by hand.
    preset: str = catalog.REC
    protected: Set[str] = field(default_factory=set)
    protected_publishers: Set[str] = field(default_factory=set)
    bound_game: str = ""
    priority_boost: str = "off"
    force_close: bool = True
    close_grace_s: float = 8.0
    affinity_mode: str = "off"
    disable_power_throttling: bool = False
    priority_separation: int = 0
    system_responsiveness: int = 0
    game_io_priority: str = "high"
    lower_apps_io_priority: bool = True
    high_resolution_timer: bool = True
    low_latency_network: bool = True
    max_mmcss: bool = True
    trim_background_memory: bool = True
    suppress_game_dvr: bool = True
    prefer_discrete_gpu: bool = True

    def to_config(self) -> dict:
        out = {flag: getattr(self, flag) for flag in _FLAGS}
        out.update(services=sorted(self.services), close=sorted(self.close), preset=self.preset,
                   paused_tasks=sorted(self.paused_tasks),
                   protected=sorted(self.protected),
                   protected_publishers=sorted(self.protected_publishers),
                   bound_game=self.bound_game, priority_boost=self.priority_boost,
                   force_close=self.force_close, close_grace_s=self.close_grace_s,
                   affinity_mode=self.affinity_mode,
                   disable_power_throttling=self.disable_power_throttling,
                   priority_separation=self.priority_separation,
                   system_responsiveness=self.system_responsiveness,
                   game_io_priority=self.game_io_priority,
                   lower_apps_io_priority=self.lower_apps_io_priority,
                   high_resolution_timer=self.high_resolution_timer,
                   low_latency_network=self.low_latency_network,
                   max_mmcss=self.max_mmcss,
                   trim_background_memory=self.trim_background_memory,
                   suppress_game_dvr=self.suppress_game_dvr,
                   prefer_discrete_gpu=self.prefer_discrete_gpu)
        return out


def preset(level: str, groups: List["AppGroup"]) -> Choices:
    """Presets select catalogued programs; Explorer always requires opt-in."""
    if level == catalog.STREAM:
        return Choices(services={s.name for s in catalog.SERVICES if s.level == catalog.REC},
                       paused_tasks={t.pattern for t in catalog.TASKS if t.level == catalog.REC},
                       close=set(), lower=True, visuals=False, explorer=False,
                       preset=catalog.STREAM)
    if level == catalog.LOW:
        return Choices(services={s.name for s in catalog.SERVICES
                                 if s.name in ("dosvc", "bits")},
                       paused_tasks=set(), close=set(), lower=False, visuals=False,
                       plan=False, gamebar=True, vcache=False, tasks=False,
                       maintenance=False, explorer=False, preset=catalog.LOW)
    wanted = {catalog.REC} if level == catalog.REC else {catalog.REC, catalog.MAX}
    # A program an AI agent runs inside is never ticked by a preset.
    hosting = {g.exe for g in groups if g.hosts}
    return Choices(services={s.name for s in catalog.SERVICES if s.level in wanted},
                   paused_tasks={t.pattern for t in catalog.TASKS if t.level in wanted},
                   close={a.exe for a in catalog.APPS if a.level in wanted and a.exe not in hosting},
                   visuals=level == catalog.MAX, explorer=False, preset=level)


def choices_from_config(data) -> Choices:
    c = Choices()
    if not isinstance(data, dict):
        return c
    for flag in _FLAGS:
        if isinstance(data.get(flag), bool):
            setattr(c, flag, data[flag])
    if isinstance(data.get("services"), list):
        c.services = {s for s in data["services"] if isinstance(s, str)}
    if isinstance(data.get("close"), list):
        c.close = {s.lower() for s in data["close"] if isinstance(s, str)}
    c.preset = data.get("preset") if data.get("preset") in (
        catalog.REC, catalog.MAX, catalog.STREAM, catalog.LOW) else "custom"
    if isinstance(data.get("protected"), list):
        c.protected = {str(s) for s in data["protected"] if str(s).strip()}
    if isinstance(data.get("protected_publishers"), list):
        c.protected_publishers = {str(s) for s in data["protected_publishers"] if str(s).strip()}
    if isinstance(data.get("bound_game"), str):
        c.bound_game = data["bound_game"]
    if data.get("priority_boost") in ("off", "above", "high"):
        c.priority_boost = data["priority_boost"]
    if isinstance(data.get("force_close"), bool):
        c.force_close = data["force_close"]
    if isinstance(data.get("close_grace_s"), (int, float)):
        c.close_grace_s = max(0.0, min(float(data["close_grace_s"]), 120.0))
    if data.get("affinity_mode") in ("off", "ccd0", "ccd1"):
        c.affinity_mode = data["affinity_mode"]
    if isinstance(data.get("disable_power_throttling"), bool):
        c.disable_power_throttling = data["disable_power_throttling"]
    if data.get("priority_separation") in (0, 26, 38):
        c.priority_separation = data["priority_separation"]
    if data.get("system_responsiveness") in (0, 10, 20):
        c.system_responsiveness = data["system_responsiveness"]
    if data.get("game_io_priority") in ("off", "normal", "high"):
        c.game_io_priority = data["game_io_priority"]
    if isinstance(data.get("lower_apps_io_priority"), bool):
        c.lower_apps_io_priority = data["lower_apps_io_priority"]
    if isinstance(data.get("high_resolution_timer"), bool):
        c.high_resolution_timer = data["high_resolution_timer"]
    if isinstance(data.get("low_latency_network"), bool):
        c.low_latency_network = data["low_latency_network"]
    if isinstance(data.get("max_mmcss"), bool):
        c.max_mmcss = data["max_mmcss"]
    if isinstance(data.get("trim_background_memory"), bool):
        c.trim_background_memory = data["trim_background_memory"]
    if isinstance(data.get("suppress_game_dvr"), bool):
        c.suppress_game_dvr = data["suppress_game_dvr"]
    if isinstance(data.get("prefer_discrete_gpu"), bool):
        c.prefer_discrete_gpu = data["prefer_discrete_gpu"]
    if isinstance(data.get("paused_tasks"), list):
        c.paused_tasks = {s for s in data["paused_tasks"] if isinstance(s, str)}
    elif c.preset == catalog.MAX:
        c.paused_tasks = {t.pattern for t in catalog.TASKS if t.level in (catalog.REC, catalog.MAX)}
    return c


@dataclass
class AppGroup:
    """Every process of one program in the signed-in session."""
    exe: str
    label: str
    spec: Optional[catalog.AppSpec]
    procs: List[Proc]
    roots: List[Proc]
    #: AI agents running under this program (closing it ends them). Presets
    #: never tick such a program; the person may.
    hosts: Tuple[str, ...] = ()

    @property
    def handles(self) -> int:
        return sum(p.handles for p in self.procs)


def running_apps(procs: List[Proc], session: int, own_pid: int,
                 path_of: Callable[[int], Optional[str]],
                 protect: Optional[Set[int]] = None) -> List[AppGroup]:
    """Programs in `session` that Game Mode could close, biggest first.

    Left out: Windows' own (anything under %SystemRoot%, except the few it
    starts again on demand), NEVER_CLOSE, and -- so a game that is already
    running is never closed -- anything a game launcher started, anything
    running from a game folder, and the pids in `protect` (the full-screen
    foreground window). A helper whose parent is another listed program is
    folded into that program: VS Code's language servers are VS Code.
    """
    windir = os.path.normcase(os.environ.get("SystemRoot") or os.environ.get("windir") or "\\Windows")
    by_pid = {p.pid: p for p in procs}
    protect = protect or set()
    by_name: Dict[str, List[Proc]] = {}
    for p in procs:
        if p.session == session and p.pid != own_pid and p.session != 0:
            by_name.setdefault(p.name.lower(), []).append(p)
    pids_by_name = {n: {p.pid for p in ps} for n, ps in by_name.items()}
    hosting = _hosts_of_work_in_progress(procs, session, by_pid)
    children: Dict[int, List[Proc]] = {}
    for p in procs:
        children.setdefault(p.ppid, []).append(p)
    groups = []
    for name, ps in by_name.items():
        closable_launcher = (catalog.is_idle_closable_launcher(name)
                             and not any(_runs_a_game(p, children) for p in ps))
        if (catalog.never_close(name) and not closable_launcher) or \
                any(p.pid == own_pid or p.pid in protect for p in ps):
            continue
        roots = [p for p in ps if p.ppid not in pids_by_name[name]] or ps[:1]
        if not closable_launcher and any(_started_by_launcher(r, by_pid) for r in roots):
            continue
        path = path_of(roots[0].pid) or ""
        if not path or catalog.in_game_folder(path) or (
                os.path.normcase(path).startswith(windir) and name not in catalog.WINDOWS_ON_DEMAND):
            continue
        spec = catalog.spec_for(name)
        hosted = sorted({hosting[p.pid] for p in ps if p.pid in hosting})
        label = spec.label if spec else os.path.basename(path)
        if hosted:
            label += f"  [runs {', '.join(hosted)} -- closing it ends that]"
        groups.append(AppGroup(name, label, spec, ps, roots, tuple(hosted)))
    return sorted(_fold_helpers(groups), key=lambda g: -g.handles)


def _hosts_of_work_in_progress(procs: List[Proc], session: int,
                               by_pid: Dict[int, Proc]) -> Dict[int, str]:
    """{pid: agent exe} for every ancestor of an AI agent in `session`.
    A parent only counts while it is OLDER than its child (PIDs are reused)."""
    hosts: Dict[int, str] = {}
    for p in procs:
        if p.session != session or not catalog.is_work_in_progress(p.name):
            continue
        seen, child, cur = set(), p, by_pid.get(p.ppid)
        while cur is not None and cur.pid not in seen and cur.create_time <= child.create_time:
            hosts.setdefault(cur.pid, p.name.lower())
            seen.add(cur.pid)
            child, cur = cur, by_pid.get(cur.ppid)
    return hosts


def _runs_a_game(launcher: Proc, children: Dict[int, List[Proc]]) -> bool:
    """Is anything that is not the launcher's own helper running under it? That
    is a game (or something it started that the user is using): not idle."""
    stack, seen = list(children.get(launcher.pid, ())), set()
    while stack:
        p = stack.pop()
        if p.pid in seen or p.create_time < launcher.create_time:
            continue
        seen.add(p.pid)
        if not catalog.is_launcher_helper(p.name):
            return True
        stack.extend(children.get(p.pid, ()))
    return False


def _started_by_launcher(proc: Proc, by_pid: Dict[int, Proc]) -> bool:
    """Is a game launcher among `proc`'s ancestors? A parent is only believed
    while it is OLDER than its child -- Windows reuses PIDs."""
    seen, child, cur = set(), proc, by_pid.get(proc.ppid)
    while cur is not None and cur.pid not in seen and cur.create_time <= child.create_time:
        if catalog.is_launcher(cur.name):
            return True
        seen.add(cur.pid)
        child, cur = cur, by_pid.get(cur.ppid)
    return False


def _fold_helpers(groups: List[AppGroup]) -> List[AppGroup]:
    changed = True
    while changed:
        changed = False
        owner = {p.pid: g for g in groups for p in g.procs}
        for g in groups:
            if g.spec and g.spec.when:   # keep its per-app close condition in force
                continue
            parents = {id(owner[r.ppid]): owner[r.ppid] for r in g.roots if r.ppid in owner}
            if len(parents) == 1 and len(g.roots) == sum(1 for r in g.roots if r.ppid in owner):
                parent = next(iter(parents.values()))
                if parent is not g:
                    parent.procs.extend(g.procs)
                    groups = [x for x in groups if x is not g]
                    changed = True
                    break
    return groups


def total_handles(procs: List[Proc]) -> int:
    return sum(p.handles for p in procs)


_HELPERS = frozenset({"msedgewebview2.exe", "conhost.exe"})


def freed_estimate(procs: List[Proc], groups: List[AppGroup], close: Set[str]) -> int:
    """Handles held by the programs in `close` PLUS the helper processes they
    own -- WebView2 is a separate process tree under its host app (40 of them,
    28,212 handles, measured here) and goes when the host goes."""
    owners = {p.pid for g in groups if g.exe in close for p in g.procs}
    by_pid = {p.pid: p for p in procs}
    total = sum(g.handles for g in groups if g.exe in close)
    def helper(name: str) -> bool:      # WebView2/conhost, and a launcher's own helpers
        low = name.lower()
        return low in _HELPERS or (catalog.is_launcher_helper(low) and not catalog.is_launcher(low))

    for p in procs:
        if not helper(p.name):
            continue
        seen, cur = set(), p
        while cur is not None and helper(cur.name) and cur.pid not in seen:
            seen.add(cur.pid)
            cur = by_pid.get(cur.ppid)
        if cur is not None and cur.pid in owners:
            total += p.handles
    return total


# ==== ON ========================================================================================
class _On:
    def __init__(self, system, journal: Journal, log: Log, tracker: Optional[Any] = None) -> None:
        self.s, self.j, self.log = system, journal, log
        self.tracker = tracker
        self.skipped: List[dict] = []

    def _skip(self, label: str, reason: str) -> None:
        self.skipped.append({"label": label, "reason": reason})
        self.log(INFO, f"{label}: {reason}")

    def plan(self, cpu: str) -> None:
        plans = self.s.plans()
        target, why = recommended_plan(cpu, plans, self.s.service(catalog.VCACHE_SERVICE) is not None)
        before = self.s.active_plan()
        if target is None or before is None:
            self.log(INFO, f"Power plan left alone: {why if target is None else 'active plan unreadable'}")
            return
        if before == target:
            self.log(OK, f"Power plan already {plans.get(target, target)} ({why})")
            return
        entry = self.j.record({"kind": "plan", "before": before, "before_name": plans.get(before, ""),
                               "after": target})
        error = self.s.set_plan(target)
        if error:
            self.log(BAD, f"Power plan not changed: {error}")
            return
        self.j.mark_done(entry)
        self.log(OK, f"Power plan {plans.get(before, before)} -> {plans.get(target, target)} ({why})")

    def registry(self, hive: str, path: str, name: str, value, label: str,
                 broadcast: str = "", kind: int = REG_DWORD) -> Optional[bool]:
        """Set one registry value, journaled. True = changed, False = already so, None = not done."""
        exists, before, old_kind = self.s.reg_get(path, name, hive)
        if exists is None:
            self.log(WARN, f"{label}: unreadable -- left alone")
            return None
        if exists and before == value:
            return False
        entry = self.j.record({"kind": "registry", "hive": hive, "path": path, "name": name,
                               "label": label, "existed": exists, "value": before,
                               "after": value, "type": old_kind if exists else kind, "broadcast": broadcast})
        error = self.s.reg_set(path, name, value, kind, hive)
        if error:
            self.log(BAD, f"{label}: not set ({error})")
            return None
        if broadcast:
            self.s.broadcast_setting_change(broadcast)
        self.j.mark_done(entry)
        return True

    def gamebar(self) -> None:
        changed = [self.registry("HKCU", GAMEBAR_KEY, name, 1, f"Windows Game Mode setting {name}")
                   for name in ("AutoGameModeEnabled", "AllowAutoGameMode")]
        if any(value is None for value in changed):
            self.log(WARN, "Windows Game Mode setting could not be fully read or applied")
            return
        self.log(OK, "Windows Game Mode setting turned on" if any(changed)
                 else "Windows Game Mode setting was already on")

    def maintenance(self, elevated: bool) -> None:
        if not elevated:
            self.log(WARN, "Automatic Maintenance: pausing it needs administrator")
            return
        done = self.registry("HKLM", MAINTENANCE_KEY, "MaintenanceDisabled", 1,
                             "Windows Automatic Maintenance")
        if done is not None:
            self.log(OK, "Windows Automatic Maintenance paused (no defrag, scans or updates "
                         "started by the maintenance window)")

    def visuals(self) -> None:
        changed = self.registry("HKCU", THEMES_KEY, "EnableTransparency", 0, "Transparency effects",
                                broadcast="ImmersiveColorSet")
        if changed is not None:
            self.log(OK, "Transparency effects " + ("turned off" if changed else "were already off"))
        animations = self.s.animations()
        if animations is None:
            self.log(WARN, "Window animations: setting unreadable -- left alone")
            return
        if not animations:
            self.log(OK, "Window animations were already off")
            return
        entry = self.j.record({"kind": "animations", "before": True})
        error = self.s.set_animations(False)
        if error:
            self.log(BAD, f"Window animations: not turned off ({error})")
            return
        self.j.mark_done(entry)
        self.log(OK, "Window animations turned off")

    def tasks(self, elevated: bool, choices: Choices) -> None:
        if not elevated:
            self.log(WARN, "Scheduled tasks: pausing them needs administrator -- skipped")
            return
        wanted = choices.paused_tasks
        if choices.preset in (catalog.REC, catalog.MAX):
            levels = {catalog.REC, catalog.MAX} if choices.preset == catalog.MAX else {catalog.REC}
            wanted = {t.pattern for t in catalog.TASKS if t.level in levels}
        try:
            found = self.s.tasks()
        except Exception as error:  # noqa: BLE001 -- the Task Scheduler COM API raises com_error
            self.log(WARN, f"Scheduled tasks could not be listed ({error}) -- left alone")
            return
        paused, refused = 0, []
        for path, enabled in found:
            spec = catalog.task_spec(path)
            if spec is None or spec.pattern not in wanted or not enabled:
                continue
            owner = getattr(self.s, "task_owner", lambda _p: None)(path)
            if owner and any(marker in owner.casefold()
                             for marker in ("trustedinstaller", "window manager")):
                refused.append(f"{spec.label} (OS-protected owner {owner})")
                continue
            running = choices.preset == catalog.MAX and self.s.task_running(path) is True
            entry = self.j.record({"kind": "task", "path": path, "label": spec.label})
            error = self.s.set_task_enabled(path, False)
            if error:
                refused.append(f"{spec.label} ({error})")
                continue
            self.j.mark_done(entry)
            paused += 1
            if running:
                error = self.s.stop_task(path)
                if error:
                    self.log(WARN, f"{spec.label}: paused for future triggers; {error}")
                else:
                    self.log(INFO, f"{spec.label}: stopped a run in progress; "
                                   "it runs again at its next trigger")
        self.log(OK, f"{paused} scheduled updater/maintenance task(s) paused")
        if refused:
            self.log(INFO if not elevated else WARN,
                     "Left alone (Windows protects them" + ("" if elevated else ", or needs administrator")
                     + "): " + "; ".join(refused[:6]) + (" ..." if len(refused) > 6 else ""))

    def vcache(self, elevated: bool) -> None:
        state = self.s.service(catalog.VCACHE_SERVICE)
        if state is None or state.running:
            return
        if state.running is None:
            self.log(WARN, f"AMD 3D V-Cache optimizer: state unreadable ({state.error}) -- left alone")
            return
        if not elevated:
            self.log(WARN, "AMD 3D V-Cache optimizer is stopped; starting it needs administrator")
            return
        entry = self.j.record({"kind": "service_start", "name": catalog.VCACHE_SERVICE})
        error = self.s.start_service(catalog.VCACHE_SERVICE)
        if error:
            self.log(BAD, f"AMD 3D V-Cache optimizer not started: {error}")
            return
        self.j.mark_done(entry)
        self.log(OK, "AMD 3D V-Cache optimizer service started")

    def services(self, names: Set[str], elevated: bool) -> None:
        for spec in catalog.SERVICES:
            if spec.name not in names:
                continue
            if spec.when == "no_wifi" and self.s.wifi_connected() is not False:
                self.log(INFO, f"{spec.label}: left running -- Wi-Fi is in use (or could not be read)")
                continue
            for name in self.s.service_names(spec.name):
                self._stop(name, spec, elevated)

    def explorer(self, session: int) -> None:
        """Last step of ON. Nothing to put back: Windows restarts the shell
        itself (AutoRestartShell), and `restart_explorer` falls back to
        starting it as the signed-in user if it does not."""
        shell = [p.pid for p in self.s.processes()
                 if p.name.lower() == "explorer.exe" and p.session == session]
        titles = [t.casefold() for t in getattr(self.s, "window_titles", lambda _pids: [])(shell)]
        if any(word in t for t in titles for word in ("copying", "moving", "deleting")):
            self.log(WARN, "Explorer: a file operation is open -- not restarting the shell")
            return
        if self.s.fullscreen_pids():
            self.log(WARN, "Explorer: a fullscreen app is foreground -- not restarting the shell")
            return
        before = sum(p.handles for p in self.s.processes()
                     if p.name.lower() == "explorer.exe" and p.session == session)
        entry = self.j.record({"kind": "explorer_restart", "handles_before": before})
        error = self.s.restart_explorer(session)
        if error:
            self.log(BAD, f"Explorer: {error}")
            return
        self.j.mark_done(entry)
        after = sum(p.handles for p in self.s.processes()
                    if p.name.lower() == "explorer.exe" and p.session == session)
        self.log(OK, f"Explorer restarted fresh: {before:,} -> {after:,} handles "
                     "(open File Explorer windows were closed)")

    def _stop(self, name: str, spec: catalog.ServiceSpec, elevated: bool) -> None:
        state = self.s.service(name)
        if state is None or state.running is False:
            return
        if state.running is None:
            self.log(WARN, f"{spec.label}: state unreadable ({state.error}) -- left alone")
            return
        if not elevated:
            self.log(WARN, f"{spec.label}: running; stopping it needs administrator")
            return
        deps = self.s.running_dependents(name)
        if deps:
            self.log(INFO, f"{spec.label}: left running, {', '.join(deps)} depends on it")
            return
        entry = self.j.record({"kind": "service_stop", "name": name, "label": spec.label,
                               "start_type": state.start_type})
        error = self.s.stop_service(name)
        if error:
            self.log(BAD, f"{spec.label}: not stopped ({error})")
            return
        self.j.mark_done(entry)
        self.log(OK, f"{spec.label}: stopped")

    def close_apps(self, groups: List[AppGroup], wanted: Set[str], maximum: bool = False,
                   protected=(), protected_publishers=(), grace: float = 8.0,
                   force: bool = True) -> None:
        """Every program is journaled first, then all are closed together."""
        chosen = [g for g in groups if g.exe in wanted]
        entries, jobs, closing = [], [], []
        from .game_config import is_protected
        for g in chosen:
            if catalog.is_never_close(g.exe):
                self._skip(g.label, "agent runner/host -- never closed by Game Mode")
                continue
            if is_protected(g.exe, g.label, protected):
                self._skip(g.label, "protected by the user")
                continue
            titles = getattr(self.s, "window_titles", lambda _pids: [])([p.pid for p in g.procs])
            busy_words = ("recording", "in a call", "call with", "meeting",
                          "screen share", "sharing your screen", "syncing", "uploading")
            if any(word in (title or "").casefold() for title in titles for word in busy_words):
                self._skip(g.label, "active call/recording/sync")
                continue
            if g.exe == "snippingtool.exe" and any(
                    (title or "").strip().casefold() == "snipping tool" for title in titles):
                self._skip(g.label, "capture overlay is open")
                continue
            if g.spec and g.spec.when == "spareprocess":
                if (not maximum or any("spareprocess" not in (self.s.details(p.pid)[1] or "").lower()
                                       for p in g.procs)
                        or self.s.has_visible_window([p.pid for p in g.procs]) is not False):
                    self._skip(g.label, "not a hidden spare process in Maximum")
                    continue
            path, cmdline, elevated = self.s.details(g.roots[0].pid)
            publisher = getattr(self.s, "publisher", lambda _path: None)(path)
            if publisher and any(str(want).casefold() in publisher.casefold()
                                 for want in (protected_publishers or ())):
                self._skip(g.label, f"protected publisher {publisher}")
                continue
            program, args = split_command_line(cmdline or "")
            extra = g.spec.reopen_args if g.spec else ""
            if extra and extra not in args:
                args = f"{args} {extra}".strip()
            reopen = g.spec.reopen if g.spec else True
            aumid = self.s.aumid(g.roots[0].pid)
            base = os.path.basename(path or program).lower()
            if base == "onedrive.exe":
                method = "shutdown"
            elif base in catalog.QUIT_ARGS:
                method = "quit-args"
            elif aumid:
                method = "uwp-tree"
            else:
                method = "polite+terminate" if force else "polite"
            state = getattr(self.s, "window_state", lambda _pids: "normal")([p.pid for p in g.procs])
            entries.append(self.j.record({
                "kind": "app_close", "exe": g.exe, "label": g.label, "path": path or program,
                "args": args, "cwd": os.path.dirname(path or program), "aumid": aumid,
                "method": method,
                "reopen": reopen and elevated is not True, "was_elevated": elevated,
                "handles": g.handles, "processes": len(g.procs), "window": state}))
            jobs.append(([(p.pid, p.create_time) for p in g.procs], path))
            closing.append(g)
        if not jobs:
            return
        self.log(INFO, f"Closing {len(jobs)} program(s) together...")
        for g, entry, error in zip(closing, entries,
                                    self.s.close_many(jobs, grace=grace, force=force)):
            if error:
                self.log(BAD, f"{g.label}: not closed ({error})")
                continue
            self.j.mark_done(entry)
            self.log(OK, f"{g.label}: closed ({len(g.procs)} process(es), {g.handles:,} handles)")

    def lower(self, groups: List[AppGroup], closed: Set[str]) -> None:
        for g in groups:
            if g.exe in closed or not (g.spec and g.spec.lower):
                continue
            lowered = 0
            for p in g.procs:
                if self.s.priority(p.pid) != NORMAL:       # only Normal is lowered
                    continue
                entry = self.j.record({"kind": "priority", "pid": p.pid, "create_time": p.create_time,
                                       "exe": g.exe, "before": NORMAL,
                                       "after": BELOW_NORMAL})
                if self.s.alive(p.pid, p.create_time) and self.s.set_priority(p.pid, BELOW_NORMAL) is None:
                    self.j.mark_done(entry)
                    lowered += 1
            if lowered:
                self.log(OK, f"{g.label}: left open, {lowered} process(es) at Below Normal priority")

    def boost_priority(self, bound_game: str, mode: str) -> None:
        """Raise the user's bound game to Above Normal/High, journaled."""
        from .session_control import priority_value
        target = priority_value(mode)
        if not bound_game or target is None:
            return
        wanted_name = os.path.basename(bound_game).casefold()
        wanted_path = os.path.normcase(os.path.abspath(bound_game)) if os.path.sep in bound_game else ""
        touched = 0
        for proc in self.s.processes():
            path, _cmdline, _elevated = self.s.details(proc.pid)
            name = proc.name.casefold()
            if not (name == wanted_name or (wanted_path and path
                                            and os.path.normcase(os.path.abspath(path)) == wanted_path)):
                continue
            before = self.s.priority(proc.pid)
            if before is None or before == target:
                continue
            entry = self.j.record({"kind": "priority", "pid": proc.pid,
                                   "create_time": proc.create_time, "exe": proc.name,
                                   "before": before, "after": target})
            if self.s.set_priority(proc.pid, target) is None:
                self.j.mark_done(entry)
                touched += 1
        if touched:
            self.log(OK, f"{os.path.basename(bound_game)}: priority raised to {mode} "
                         f"({touched} process(es))")

    def tune_game(self, bound_game: str, affinity_mode: str,
                  disable_throttling: bool, total_threads: int) -> None:
        """Affinity and EcoQoS for the user-bound game, each journaled."""
        from .session_control import affinity_mask
        mask = affinity_mask(affinity_mode, total_threads)
        if not bound_game or (mask is None and not disable_throttling):
            return
        wanted_name = os.path.basename(bound_game).casefold()
        wanted_path = os.path.normcase(os.path.abspath(bound_game)) if os.path.sep in bound_game else ""
        for proc in self.s.processes():
            path, _cmdline, _elevated = self.s.details(proc.pid)
            name = proc.name.casefold()
            if not (name == wanted_name or (wanted_path and path
                                            and os.path.normcase(os.path.abspath(path)) == wanted_path)):
                continue
            if mask is not None:
                before = getattr(self.s, "get_affinity", lambda _pid: None)(proc.pid)
                if before is not None and before != mask:
                    entry = self.j.record({"kind": "affinity", "pid": proc.pid,
                                           "create_time": proc.create_time, "exe": proc.name,
                                           "before": before, "after": mask})
                    if getattr(self.s, "set_affinity", lambda _p, _m: "unsupported")(
                            proc.pid, mask) is None:
                        self.j.mark_done(entry)
                        self.log(OK, f"{proc.name}: affinity set to {affinity_mode}")
            if disable_throttling:
                before = getattr(self.s, "power_throttling", lambda _pid: None)(proc.pid)
                if before is True:
                    entry = self.j.record({"kind": "power_throttling", "pid": proc.pid,
                                           "create_time": proc.create_time, "exe": proc.name,
                                           "before": True, "after": False})
                    if getattr(self.s, "set_power_throttling", lambda _p, _e: "unsupported")(
                            proc.pid, False) is None:
                        self.j.mark_done(entry)
                        self.log(OK, f"{proc.name}: power throttling disabled")

    def multimedia(self, priority_separation: int, system_responsiveness: int) -> None:
        if priority_separation:
            self.registry("HKLM", r"SYSTEM\CurrentControlSet\Control\PriorityControl",
                          "Win32PrioritySeparation", int(priority_separation),
                          "Win32PrioritySeparation")
        if system_responsiveness:
            self.registry("HKLM",
                          r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
                          "SystemResponsiveness", int(system_responsiveness),
                          "MMCSS SystemResponsiveness")

    def boost_io_priority(self, bound_game: str, mode: str) -> None:
        """Raise the user's bound game to High I/O priority, journaled."""
        if not bound_game or mode == "off":
            return
        target = 3 if mode == "high" else 2
        wanted_name = os.path.basename(bound_game).casefold()
        wanted_path = os.path.normcase(os.path.abspath(bound_game)) if os.path.sep in bound_game else ""
        touched = 0
        for proc in self.s.processes():
            path, _cmdline, _elevated = self.s.details(proc.pid)
            name = proc.name.casefold()
            if not (name == wanted_name or (wanted_path and path and os.path.normcase(os.path.abspath(path)) == wanted_path)):
                continue
            before = getattr(self.s, "io_priority", lambda _pid: None)(proc.pid)
            if before is None or before == target:
                continue
            entry = self.j.record({"kind": "io_priority", "pid": proc.pid,
                                   "create_time": proc.create_time, "exe": proc.name,
                                   "before": before, "after": target})
            if getattr(self.s, "set_io_priority", lambda _p, _v: "unsupported")(proc.pid, target) is None:
                self.j.mark_done(entry)
                touched += 1
        if touched:
            from .system import IO_PRIORITY_NAMES
            self.log(OK, f"{os.path.basename(bound_game)}: disk I/O priority set to {IO_PRIORITY_NAMES.get(target, target)} ({touched} process(es))")

    _IO_DEMOTE_HELPERS = frozenset({
        "battle.net.exe", "agent.exe", "steam.exe", "steamwebhelper.exe",
        "epicgameslauncher.exe", "epicwebhelper.exe", "eadesktop.exe",
        "msedgewebview2.exe", "curse.agent.host.exe",
    })

    def lower_io_priority(self, groups: List[AppGroup], closed: Set[str]) -> None:
        """Demote background apps and launchers/WebView2 left open to Very Low (0) disk I/O priority."""
        lowered = 0
        seen_pids: Set[int] = set()

        def _demote(pid: int, create_time: float, exe: str) -> None:
            nonlocal lowered
            if pid in seen_pids:
                return
            seen_pids.add(pid)
            before = getattr(self.s, "io_priority", lambda _pid: None)(pid)
            if before is None or before == 0:
                return
            entry = self.j.record({"kind": "io_priority", "pid": pid,
                                   "create_time": create_time, "exe": exe,
                                   "before": before, "after": 0})
            if self.s.alive(pid, create_time) and getattr(self.s, "set_io_priority", lambda _p, _v: "unsupported")(pid, 0) is None:
                self.j.mark_done(entry)
                lowered += 1

        for g in groups:
            if g.exe in closed:
                continue
            for p in g.procs:
                _demote(p.pid, p.create_time, g.exe)

        try:
            all_procs = self.s.processes()
        except Exception:
            logger.warning("lower_io_priority: falling back after an error", exc_info=True)
            all_procs = []
        for p in all_procs:
            low = p.name.casefold()
            if low in self._IO_DEMOTE_HELPERS and low not in closed:
                _demote(p.pid, p.create_time, low)

        if lowered:
            self.log(OK, f"Background disk I/O demoted to Very Low ({lowered} process(es))")

    def lower_memory_priority(self, groups: List[AppGroup], closed: Set[str],
                              bound_game: str = "") -> None:
        """Demote background apps & helpers to Memory Priority Very Low (1) so Windows
        always pages them out before touching the game's working set."""
        wanted_name = os.path.basename(bound_game).casefold() if bound_game else ""
        lowered = 0
        seen_pids: Set[int] = set()

        def _demote(pid: int, create_time: float, exe: str) -> None:
            nonlocal lowered
            if pid in seen_pids:
                return
            seen_pids.add(pid)
            before = getattr(self.s, "memory_priority", lambda _pid: None)(pid)
            if before is None or before <= 1:
                return
            entry = self.j.record({"kind": "memory_priority", "pid": pid,
                                   "create_time": create_time, "exe": exe,
                                   "before": before, "after": 1})
            if self.s.alive(pid, create_time) and getattr(self.s, "set_memory_priority", lambda _p, _v: "unsupported")(pid, 1) is None:
                self.j.mark_done(entry)
                lowered += 1

        for g in groups:
            if g.exe in closed or (wanted_name and g.exe.casefold() == wanted_name):
                continue
            for p in g.procs:
                _demote(p.pid, p.create_time, g.exe)

        try:
            all_procs = self.s.processes()
        except Exception:
            logger.warning("lower_memory_priority: falling back after an error", exc_info=True)
            all_procs = []
        for p in all_procs:
            low = p.name.casefold()
            if low in self._IO_DEMOTE_HELPERS and low != wanted_name and low not in closed:
                _demote(p.pid, p.create_time, low)

        if lowered:
            self.log(OK, f"Background memory priority demoted to Very Low ({lowered} process(es) — game RAM protected)")

    _POWER_LATENCY_SETTINGS = (
        ("SUB_PCIEXPRESS", "ASPM", 0, "PCIe Link State Power Management (Off)"),
        ("2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", 0, "USB Selective Suspend (Disabled)"),
        ("SUB_DISK", "DISKIDLE", 0, "Hard Disk Turn-Off Timeout (Never)"),
    )

    def power_latency_guard(self, elevated: bool) -> None:
        """Disable PCIe ASPM, USB selective suspend, and disk idle sleep on the active AC
        plan (keeping Balanced active for X3D V-Cache core parking!). Reverted on OFF."""
        if not elevated:
            return
        scheme = self.s.active_plan()
        if not scheme:
            return
        getter = getattr(self.s, "get_power_ac", None)
        setter = getattr(self.s, "set_power_ac", None)
        if not callable(getter) or not callable(setter):
            return
        tuned = []
        for subgroup, setting, target, label in self._POWER_LATENCY_SETTINGS:
            before = getter(scheme, subgroup, setting)
            if before is None or before == target:
                continue
            entry = self.j.record({
                "kind": "power_setting", "scheme": scheme, "subgroup": subgroup,
                "setting": setting, "before": before, "after": target, "label": label,
            })
            if setter(scheme, subgroup, setting, target) is None:
                self.j.mark_done(entry)
                tuned.append(label)
        if tuned:
            self.log(OK, "Active power plan anti-stutter tuning: " + ", ".join(tuned))

    _CCD_ISOLATE_HELPERS = frozenset({
        "battle.net.exe", "agent.exe", "steam.exe", "steamwebhelper.exe",
        "epicgameslauncher.exe", "epicwebhelper.exe", "eadesktop.exe",
        "msedgewebview2.exe", "amdrsserv.exe", "radeonsoftware.exe",
        "amdrssrcext.exe", "taskmgr.exe", "curse.agent.host.exe",
    })

    def isolate_background_affinity(self, groups: List[AppGroup], closed: Set[str],
                                    affinity_mode: str, total_threads: int,
                                    bound_game: str = "") -> None:
        """On Dual-CCD CPUs (e.g. AMD Ryzen 9 9950X3D/7950X3D), pin background apps
        and non-game helpers (Battle.net, SteamWebHelper, WebView2, AMD Adrenalin
        companion, Taskmgr) to the opposite CCD so the game on CCD0 (3D V-Cache)
        gets exclusive execution without cache or thread contention."""
        from .session_control import affinity_mask
        if affinity_mode not in ("ccd0", "ccd1") or not total_threads or total_threads < 4:
            return
        bg_mode = "ccd1" if affinity_mode == "ccd0" else "ccd0"
        bg_mask = affinity_mask(bg_mode, total_threads)
        if bg_mask is None:
            return
        wanted_name = os.path.basename(bound_game).casefold() if bound_game else ""
        touched = 0
        seen_pids: Set[int] = set()

        def _pin(pid: int, create_time: float, exe: str) -> None:
            nonlocal touched
            if pid in seen_pids:
                return
            seen_pids.add(pid)
            before = getattr(self.s, "get_affinity", lambda _pid: None)(pid)
            if before is None or before == bg_mask:
                return
            entry = self.j.record({"kind": "affinity", "pid": pid,
                                   "create_time": create_time, "exe": exe,
                                   "before": before, "after": bg_mask})
            if getattr(self.s, "set_affinity", lambda _pid, _mask: "unsupported")(
                    pid, bg_mask) is None:
                self.j.mark_done(entry)
                touched += 1

        for g in groups:
            if g.exe in closed or (wanted_name and g.exe.casefold() == wanted_name):
                continue
            for p in g.procs:
                _pin(p.pid, p.create_time, g.exe)

        # Also isolate active launchers, WebView2 hosts, and GPU companion UIs that
        # running_apps() excludes from closing (measured stealing CCD0 V-Cache during WoW).
        try:
            all_procs = self.s.processes()
        except Exception:
            logger.warning("isolate_background_affinity: falling back after an error", exc_info=True)
            all_procs = []
        for p in all_procs:
            low = p.name.casefold()
            if low in self._CCD_ISOLATE_HELPERS and low != wanted_name and low not in closed:
                _pin(p.pid, p.create_time, low)

        if touched:
            self.log(OK, f"Dual-CCD X3D Isolation: {touched} background process(es) pinned to {bg_mode.upper()} "
                         f"(reserving {affinity_mode.upper()} V-Cache exclusively for game)")

    def timer_resolution(self, enabled: bool) -> None:
        if not enabled:
            return
        error = getattr(self.s, "set_timer_resolution", lambda _p: "unsupported")(5000)
        if error:
            self.log(WARN, f"Timer resolution: could not set to 0.5ms ({error})")
            return
        entry = self.j.record({"kind": "timer_resolution", "period_100ns": 5000})
        self.j.mark_done(entry)
        if getattr(self, "tracker", None):
            self.tracker.track_timer(
                lambda: getattr(self.s, "cancel_timer_resolution", lambda _p: None)(5000),
                "high_resolution_timer_5000",
            )
        self.log(OK, "High-resolution timer set to 0.5ms (maximum responsiveness)")

    def low_latency_network(self, enabled: bool, elevated: bool) -> None:
        if not enabled:
            return
        if not elevated:
            self.log(WARN, "Low-latency network (TcpAckFrequency/TCPNoDelay) needs administrator")
            return
        adapters = getattr(self.s, "active_network_interfaces", lambda: [])()
        if not adapters:
            self.log(INFO, "No active network adapters with default gateway found for low-latency tuning")
            return
        applied = 0
        for guid in adapters:
            path = rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}"
            for name in ("TcpAckFrequency", "TCPNoDelay"):
                res = self.registry("HKLM", path, name, 1, f"Network {name} on {guid[:8]}...")
                if res is not None:
                    applied += 1
        qos_res = self.registry("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Psched",
                                "NonBestEffortLimit", 0, "Network QoS reserved bandwidth limit (0%)")
        if qos_res is not None:
            applied += 1
        if applied:
            self.log(OK, f"Network low-latency applied ({applied} parameters tuned: TcpAckFrequency=1, TCPNoDelay=1, NonBestEffortLimit=0)")

    def max_mmcss(self, enabled: bool, elevated: bool) -> None:
        if not enabled:
            return
        if not elevated:
            self.log(WARN, "Max GPU & MMCSS scheduling needs administrator")
            return
        import winreg
        sp_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
        games_path = rf"{sp_path}\Tasks\Games"
        results = [
            self.registry("HKLM", sp_path, "NetworkThrottlingIndex", 0xFFFFFFFF, "MMCSS NetworkThrottlingIndex"),
            self.registry("HKLM", games_path, "GPU Priority", 8, "MMCSS Games GPU Priority"),
            self.registry("HKLM", games_path, "Priority", 6, "MMCSS Games Priority"),
            self.registry("HKLM", games_path, "Scheduling Category", "High", "MMCSS Games Scheduling Category", kind=winreg.REG_SZ),
            self.registry("HKLM", games_path, "SFIO Priority", "High", "MMCSS Games SFIO Priority", kind=winreg.REG_SZ),
        ]
        applied = sum(1 for r in results if r is not None)
        if applied == len(results):
            self.log(OK, "MMCSS tuned for max performance: GPU Priority 8, Games Task High, File I/O High, Network Throttling disabled")
        elif applied:
            self.log(WARN, f"MMCSS partially applied ({applied}/{len(results)} values written)")
        else:
            self.log(WARN, "MMCSS tuning refused: no registry values could be written")

    def trim_memory(self, groups: List[AppGroup], closed: Set[str], bound_game: str,
                    elevated: bool = False) -> None:
        """Trim working sets of background processes and purge Standby RAM when elevated."""
        wanted_name = os.path.basename(bound_game).casefold() if bound_game else ""
        wanted_path = os.path.normcase(os.path.abspath(bound_game)) if bound_game and os.path.sep in bound_game else ""
        trimmed = 0
        for g in groups:
            if g.exe in closed:
                continue
            for p in g.procs:
                path, _cmd, _elev = self.s.details(p.pid)
                name = p.name.casefold()
                if (wanted_name and name == wanted_name) or (wanted_path and path and os.path.normcase(os.path.abspath(path)) == wanted_path):
                    continue
                if self.s.alive(p.pid, p.create_time):
                    if getattr(self.s, "trim_working_set", lambda _pid: False)(p.pid):
                        trimmed += 1
        if trimmed:
            self.log(OK, f"Trimmed background process working sets ({trimmed} process(es) trimmed to maximize game RAM)")
        if elevated:
            try:
                from core.memory_standby import purge_standby_list
                ok, _msg, freed_mb = purge_standby_list()
                if ok and freed_mb >= 1.0:
                    self.log(OK, f"Standby RAM list purged ({freed_mb:.0f} MB released to Free RAM)")
            except Exception as exc:
                logger.debug("game mode: standby RAM purge skipped: %s", exc)

    def game_dvr(self, suppress: bool) -> None:
        if not suppress:
            return
        gcs = r"System\GameConfigStore"
        dvr = r"Software\Microsoft\Windows\CurrentVersion\GameDVR"
        results = [
            self.registry("HKCU", gcs, "GameDVR_Enabled", 0, "GameDVR_Enabled"),
            self.registry("HKCU", gcs, "GameDVR_FSEBehaviorMode", 2, "GameDVR_FSEBehaviorMode"),
            self.registry("HKCU", gcs, "GameDVR_HonorUserFSEBehaviorMode", 1, "GameDVR_HonorUserFSEBehaviorMode"),
            self.registry("HKCU", gcs, "GameDVR_DXGIHonorFSEWindowsCompatible", 1, "GameDVR_DXGIHonorFSEWindowsCompatible"),
            self.registry("HKCU", gcs, "GameDVR_EFSEFeatureFlags", 0, "GameDVR_EFSEFeatureFlags"),
            self.registry("HKCU", dvr, "AppCaptureEnabled", 0, "GameDVR AppCaptureEnabled"),
            self.registry("HKCU", dvr, "HistoricalCaptureEnabled", 0, "GameDVR HistoricalCaptureEnabled"),
        ]
        applied = sum(1 for r in results if r is not None)
        if applied == len(results):
            self.log(OK, "Xbox Game DVR background capture suppressed (GPU encoder contention eliminated, DirectFlip enabled)")
        elif applied:
            self.log(WARN, f"Xbox Game DVR partially suppressed ({applied}/{len(results)} values written)")
        else:
            self.log(WARN, "Xbox Game DVR suppression refused: no registry values could be written")

    def discrete_gpu(self, bound_game: str, prefer: bool) -> None:
        if not prefer or not bound_game:
            return
        wanted_path = bound_game
        if os.path.sep not in bound_game:
            for p in self.s.processes():
                if p.name.casefold() == bound_game.casefold():
                    path, _c, _e = self.s.details(p.pid)
                    if path:
                        wanted_path = path
                        break
        if os.path.sep not in wanted_path:
            self.log(INFO, f"{bound_game}: DirectX discrete GPU preference skipped until full executable path is known")
            return
        path = r"Software\Microsoft\DirectX\UserGpuPreferences"
        res = self.registry("HKCU", path, wanted_path, "GpuPreference=2;",
                            f"{os.path.basename(wanted_path)} Discrete GPU preference",
                            kind=REG_SZ)
        if res is not None:
            self.log(OK, f"{os.path.basename(wanted_path)}: High-Performance Discrete GPU forced in DirectX")


def turn_on(system, choices: Choices, journal: Journal, log: Log, own_pid: int,
            session: int, resource_tracker: Optional[Any] = None, **kwargs: Any) -> dict:
    with OPERATION_LOCK, operation_lock("Game Mode ON"):
        if journal.load():
            raise RuntimeError("Game Mode is already ON; use OFF to restore it first")
        report = []
        def say(level, text):
            report.append({"level": level, "text": text})
            log(level, text)
        try:
            if resource_tracker is not None:
                result = _turn_on(system, choices, journal, say, own_pid, session, resource_tracker)
            else:
                result = _turn_on(system, choices, journal, say, own_pid, session)
            from core.timeline import record
            record(os.path.dirname(journal.folder), "game_mode", "on", "Game Mode ON", {"changes": len(journal.actions), "handles_before": result.get("handles_before"), "handles_after": result.get("handles_after")})
            return result
        except Exception:
            from core.timeline import record
            record(os.path.dirname(journal.folder), "game_mode", "on", "Game Mode ON interrupted; recovery may be needed", {"changes": len(journal.actions)}, "error")
            raise
        finally:
            if journal.active:
                journal.data["on_report"] = report
                _history_start(journal, say)


def _history_start(journal: Journal, log: Log, only_missing=False) -> None:
    try:
        data = journal.data
        if only_missing and any(e["started"] == data.get("started") for e in
                                session_history.load_history(None, folder=journal.folder)):
            return
        session_history.record_session_start(
            None, data.get("preset", "Unknown"), len(journal.actions),
            data.get("handles_before"), data.get("processes_before"),
            started=data.get("started"), actions=journal.actions, report=data.get("on_report", []),
            handles_after=data.get("handles_after"), processes_after=data.get("processes_after"),
            metrics=data.get("metrics_before"), folder=journal.folder)
    except (OSError, ValueError, TypeError) as error:
        logger.warning("game mode: could not save session history: %s", error)
        log(WARN, f"Session history could not be saved: {error}")


def _history_end(journal: Journal, data: dict, report: list, log: Log,
                 complete: bool, restored: int) -> None:
    try:
        session_history.record_session_end(
            None, report, data.get("handles_after"), data.get("processes_after"),
            started=data.get("started"), complete=complete, restored=restored,
            metrics=data.get("metrics_after"), folder=journal.folder)
    except (OSError, ValueError, TypeError) as error:
        logger.warning("game mode: could not save restore history: %s", error)
        log(WARN, f"Restore history could not be saved: {error}")


def _turn_on(system, choices: Choices, journal: Journal, log: Log, own_pid: int,
             session: int, resource_tracker: Optional[Any] = None, **kwargs: Any) -> dict:
    """Apply `choices`. Returns {handles_before, handles_after, processes_before, ...}."""
    elevated = system.is_admin()
    procs = system.processes()
    journal.begin(handles_before=total_handles(procs), processes_before=len(procs),
                  elevated=elevated, preset={
                      catalog.REC: "Recommended", catalog.MAX: "Maximum",
                      catalog.STREAM: "Streaming", catalog.LOW: "Low power",
                  }.get(choices.preset, "Custom"))
    try:
        from .metrics import snapshot
        journal.data["metrics_before"] = snapshot(system)
        journal.save()
    except Exception:
        logger.debug("game mode: metrics snapshot failed", exc_info=True)
    _history_start(journal, log)
    on = _On(system, journal, log, tracker=resource_tracker)
    on.multimedia(choices.priority_separation, choices.system_responsiveness)
    if choices.max_mmcss:
        on.max_mmcss(choices.max_mmcss, elevated)
    if choices.suppress_game_dvr:
        on.game_dvr(choices.suppress_game_dvr)
    if choices.low_latency_network:
        on.low_latency_network(choices.low_latency_network, elevated)
    if choices.high_resolution_timer:
        on.timer_resolution(choices.high_resolution_timer)
    if choices.plan:
        on.plan(system.cpu_name())
        on.power_latency_guard(elevated)
    if choices.gamebar:
        on.gamebar()
    if choices.vcache:
        on.vcache(elevated)
    if choices.maintenance:
        on.maintenance(elevated)
    if choices.tasks:
        on.tasks(elevated, choices)
    if choices.visuals:
        on.visuals()
    on.services(choices.services, elevated)
    groups = running_apps(procs, session, own_pid, lambda pid: system.details(pid)[0],
                          system.fullscreen_pids())
    on.close_apps(groups, choices.close, choices.preset == catalog.MAX,
                  protected=choices.protected,
                  protected_publishers=choices.protected_publishers,
                  grace=choices.close_grace_s, force=choices.force_close)
    journal.data["skipped"] = list(on.skipped)

    target_game = detect_running_game(system, choices.bound_game)
    effective_affinity = choices.affinity_mode
    is_x3d = dual_ccd_x3d(system.cpu_name())
    if effective_affinity == "off" and is_x3d and target_game:
        effective_affinity = "ccd0"

    effective_prio = choices.priority_boost
    if effective_prio == "off" and target_game:
        effective_prio = "high"

    effective_io = choices.game_io_priority
    if effective_io == "off" and target_game:
        effective_io = "high"

    journal.data["game_tuning"] = {
        "bound_game": choices.bound_game,
        "affinity_mode": effective_affinity if (is_x3d or choices.affinity_mode != "off") else "off",
        "priority_boost": effective_prio if (target_game or choices.priority_boost != "off") else "high",
        "game_io_priority": effective_io if (target_game or choices.game_io_priority != "off") else "high",
        "disable_power_throttling": bool(choices.disable_power_throttling),
    }
    if target_game and choices.prefer_discrete_gpu:
        on.discrete_gpu(target_game, choices.prefer_discrete_gpu)
    if choices.lower:
        on.lower(groups, choices.close)
    if choices.lower_apps_io_priority:
        on.lower_io_priority(groups, choices.close)
        on.lower_memory_priority(groups, choices.close, target_game)
    if choices.trim_background_memory:
        on.trim_memory(groups, choices.close, target_game, elevated=elevated)
    if target_game:
        on.boost_priority(target_game, effective_prio)
        if effective_io != "off":
            on.boost_io_priority(target_game, effective_io)
        on.tune_game(target_game, effective_affinity,
                     choices.disable_power_throttling, os.cpu_count() or 0)
    if is_x3d and effective_affinity in ("ccd0", "ccd1"):
        on.isolate_background_affinity(groups, choices.close, effective_affinity,
                                       os.cpu_count() or 0, target_game)
    if choices.explorer:
        on.explorer(session)
    time.sleep(1.0)
    after = system.processes()
    journal.data.update(handles_after=total_handles(after), processes_after=len(after))
    try:
        from .metrics import snapshot
        journal.data["metrics_after"] = snapshot(system)
    except Exception:
        logger.debug("game mode: metrics snapshot failed", exc_info=True)
    journal.save()
    return dict(journal.data)


def enforce(system, journal: Journal, log: Log,
            cancel_check: Optional[Callable[[], bool]] = None, **kwargs: Any) -> int:
    if cancel_check and cancel_check():
        return 0
    if not OPERATION_LOCK.acquire(blocking=False):
        return 0
    try:
        try:
            with operation_lock("Game Mode enforce", timeout_ms=0):
                if not journal.load():
                    return 0
                if cancel_check is not None:
                    count = _enforce(system, journal, log, cancel_check)
                else:
                    count = _enforce(system, journal, log)
                if count:
                    from core.timeline import record
                    record(os.path.dirname(journal.folder), "game_mode", "enforce", f"Game Mode re-stopped {count} service(s)", {"services": count})
                return count
        except OperationBusy as exc:
            logger.info("Game Mode enforce skipped: %s", exc)
            return 0
    finally:
        OPERATION_LOCK.release()


def session_age(journal: Journal) -> Optional[int]:
    started = journal.data.get("started")
    if not isinstance(started, (int, float)) or started <= 0 or not started < float("inf"):
        return None
    return max(0, int(time.time() - started))


def age_text(journal: Journal) -> str:
    age = session_age(journal)
    if age is None:
        return "ON (duration unknown)"
    return f"ON for {age // 3600} h {age % 3600 // 60} min"


def long_session_warning(journal: Journal) -> str:
    return (f"Game Mode is {age_text(journal)}. Windows Update, maintenance and updater tasks "
            "are still paused. Game Mode OFF is recommended.")


def _enforce(system, journal: Journal, log: Log,
             cancel_check: Optional[Callable[[], bool]] = None) -> int:
    """While ON: stop again any service Game Mode stopped that Windows has
    started again -- at most MAX_RESTOPS times each, then it is left running
    and said so once (something genuinely needs it)."""
    age = session_age(journal)
    if age is not None and age > LONG_SESSION_S:
        log(WARN, long_session_warning(journal))
    count = 0
    for entry in journal.actions:
        if cancel_check and cancel_check():
            break
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        if catalog.service_spec(entry["name"]) is None:
            continue
        if entry.get("kind") != "service_stop" or not entry.get("done") or entry.get("gave_up"):
            continue
        state = system.service(entry["name"])
        if state is None or not state.running:
            continue
        label = entry.get("label") or entry["name"]
        if entry.get("restops", 0) >= MAX_RESTOPS:
            entry["gave_up"] = True
            journal.save()
            log(WARN, f"{label} keeps being started by Windows -- left running from now on")
            continue
        if system.stop_service(entry["name"]) is None:
            entry["restops"] = entry.get("restops", 0) + 1
            journal.save()
            count += 1
            log(INFO, f"{label} was started again by Windows -- stopped it again")

    # Keep newly spawned helper processes (Battle.net/WebView2/Adrenalin) pinned to
    # the background CCD, and tune the bound game if it was launched after Game Mode ON.
    _enforce_late_game_tuning(system, journal, log)
    _enforce_ccd_isolation(system, journal, log, cancel_check)
    return count


def _enforce_late_game_tuning(system, journal: Journal, log: Log) -> int:
    """If the bound/detected game started AFTER Game Mode turned ON, tune it immediately."""
    cfg = journal.data.get("game_tuning")
    if not isinstance(cfg, dict):
        return 0
    target_game = detect_running_game(system, cfg.get("bound_game", ""))
    if not target_game:
        return 0
    wanted = os.path.basename(target_game).casefold()
    already_pids = {
        e.get("pid") for e in journal.actions
        if isinstance(e, dict) and e.get("done") and not e.get("undone")
        and (e.get("exe") or "").casefold() == wanted
        and e.get("kind") in ("priority", "affinity", "io_priority")
    }
    try:
        procs = [p for p in system.processes() if p.name.casefold() == wanted and p.pid not in already_pids]
    except Exception:
        logger.warning("_enforce_late_game_tuning: falling back after an error", exc_info=True)
        return 0
    if not procs:
        return 0
    on = _On(system, journal, log)
    prio = cfg.get("priority_boost") or "high"
    io_prio = cfg.get("game_io_priority") or "high"
    aff = cfg.get("affinity_mode") or ("ccd0" if dual_ccd_x3d(system.cpu_name()) else "off")
    if prio != "off":
        on.boost_priority(target_game, prio)
    if io_prio != "off":
        on.boost_io_priority(target_game, io_prio)
    on.tune_game(target_game, aff, bool(cfg.get("disable_power_throttling", True)), os.cpu_count() or 0)
    journal.save()
    return len(procs)


def _enforce_ccd_isolation(system, journal: Journal, log: Log,
                           cancel_check: Optional[Callable[[], bool]] = None) -> int:
    bg_masks = [
        e.get("after") for e in journal.actions
        if isinstance(e, dict) and e.get("kind") == "affinity" and e.get("done")
        and not e.get("undone") and (e.get("exe") or "").lower() != ""
        and (e.get("exe") or "").lower() not in _COMMON_GAME_EXES
    ]
    if not bg_masks:
        return 0
    bg_mask = bg_masks[-1]
    if not isinstance(bg_mask, int) or bg_mask <= 0:
        return 0
    try:
        procs = system.processes()
    except Exception:
        logger.warning("_enforce_ccd_isolation: falling back after an error", exc_info=True)
        return 0
    pinned = 0
    for p in procs:
        if cancel_check and cancel_check():
            break
        low = p.name.casefold()
        if low not in _On._CCD_ISOLATE_HELPERS:
            continue
        before = getattr(system, "get_affinity", lambda _pid: None)(p.pid)
        if before is None or before == bg_mask:
            continue
        entry = journal.record({"kind": "affinity", "pid": p.pid,
                                "create_time": p.create_time, "exe": low,
                                "before": before, "after": bg_mask})
        if getattr(system, "set_affinity", lambda _pid, _mask: "unsupported")(p.pid, bg_mask) is None:
            journal.mark_done(entry)
            pinned += 1
    if pinned:
        journal.save()
        log(INFO, f"Dual-CCD X3D Isolation: pinned {pinned} newly spawned background process(es) to background CCD")
    return pinned


def undo_action(system, journal: Journal, index: int, log: Log) -> tuple:
    """Put one journaled change back while Game Mode stays ON."""
    actions = journal.actions
    if not 0 <= index < len(actions):
        return False, "change not found"
    entry = actions[index]
    if entry.get("undone"):
        return False, "already undone"
    handler = _RESTORE.get(entry.get("kind"))
    if handler is None:
        return False, "this change cannot be undone on its own"
    messages: List[dict] = []

    def say(level, text):
        messages.append({"level": level, "text": text})
        log(level, text)

    try:
        ok = handler(system, entry, say, {"reopened": [], "priority": {}, "tasks": 0})
    except Exception as error:  # noqa: BLE001 -- keep the journal recoverable
        logger.exception("game mode: selective undo failed for %r", entry)
        return False, str(error)
    if not ok:
        return False, messages[-1]["text"] if messages else "restore was refused"
    entry["undone"] = True
    journal.save()
    return True, messages[-1]["text"] if messages else "change undone"


# ==== OFF =======================================================================================
def turn_off(system, journal: Journal, log: Log, settle: float = 10.0,
             resource_tracker: Optional[Any] = None, force: bool = False, **kwargs: Any) -> List[dict]:
    """Serialize OFF after ON/enforce, retaining every unresolved change."""
    lock_acquired = False
    try:
        if OPERATION_LOCK.acquire(blocking=not force, timeout=3.0 if force else -1):
            lock_acquired = True
    except Exception as exc:
        logger.debug("Could not acquire OPERATION_LOCK: %s", exc)
    try:
        try:
            with operation_lock("Game Mode OFF", timeout_ms=3000 if force else 10000):
                if not journal.load():
                    return []
                from core.timeline import record
                record(os.path.dirname(journal.folder), "game_mode", "recovery", "Game Mode restore attempt", {"changes": len(journal.actions)})
                if force or resource_tracker is not None:
                    report = _turn_off(system, journal, log, settle, resource_tracker, force)
                else:
                    report = _turn_off(system, journal, log, settle)
                incomplete = journal.active
                record(os.path.dirname(journal.folder), "game_mode", "off_failed" if incomplete else "off", "Game Mode recovery incomplete" if incomplete else "Game Mode OFF: restore completed", {"remaining": len(journal.actions), "warnings": sum(r.get("level") in (WARN, BAD) for r in report)}, "error" if incomplete else "warning" if any(r.get("level") in (WARN, BAD) for r in report) else "info")
                return report
        except OperationBusy as exc:
            if force:
                log(WARN, f"Operation lock busy ({exc}) but force=True -- proceeding with forced restore")
                if not journal.load():
                    return []
                if force or resource_tracker is not None:
                    report = _turn_off(system, journal, log, settle, resource_tracker, force)
                else:
                    report = _turn_off(system, journal, log, settle)
                return report
            raise
    finally:
        if lock_acquired:
            try:
                OPERATION_LOCK.release()
            except Exception as exc:
                logger.debug("Could not release OPERATION_LOCK: %s", exc)


def _turn_off(system, journal: Journal, log: Log, settle: float,
              resource_tracker: Optional[Any] = None, force: bool = False, **kwargs: Any) -> List[dict]:
    report: List[dict] = []

    def say(level: str, text: str) -> None:
        report.append({"level": level, "text": text})
        log(level, text)

    if journal.data.get("corrupt"):
        say(BAD, f"The Game Mode journal could not be read ({journal.data['corrupt']}); "
                 "nothing could be put back automatically. Game Mode stays ON; journal kept.")
        _history_end(journal, {}, report, say, complete=False, restored=0)
        if force:
            try:
                os.remove(journal.path)
            except Exception as exc:
                logger.debug("Could not remove corrupt journal %s: %s", journal.path, exc)
            journal.data = {}
            say(OK, "Force OFF: corrupt journal cleared.")
        return report
    if not journal.active:
        return report
    _history_start(journal, say, only_missing=True)
    history_data = dict(journal.data)
    ctx: dict = {"reopened": [], "priority": {}, "tasks": 0}
    failed, validated = [], []
    for entry in reversed(journal.actions):
        if entry.get("undone"):
            continue
        try:
            if not _valid_entry(system, entry):
                say(BAD, f"Rejected journal entry {entry!r}: not something Game Mode changes")
                continue
            validated.append(entry)
            if not _RESTORE[entry["kind"]](system, entry, say, ctx):
                failed.append(entry)
        except Exception as error:  # noqa: BLE001 -- keep the way back after any refusal
            logger.exception("game mode: restoring %s failed", entry)
            say(BAD, f"{entry!r}: restore failed ({error})")
            failed.append(entry)
    _say_priorities(ctx, say)
    if ctx.get("quiet") and hasattr(system, "keep_minimized"):
        # On its own thread: OFF does not wait the 15 s it watches for.
        threading.Thread(target=system.keep_minimized, args=(list(ctx["quiet"]),),
                         daemon=True, name="game-mode-keep-minimized").start()
    if ctx["tasks"]:
        say(OK, f"{ctx['tasks']} scheduled task(s) enabled again")
    pending = _verify_reopened(system, ctx["reopened"], say, settle)
    failed.extend(e for e in validated if e.get("kind") == "app_close"
                  and e.get("exe") in pending and e not in failed)
    try:
        from .health_audit import verify_restored
        for issue in verify_restored(system, validated):
            say(BAD, f"Restore verification: {issue}")
    except Exception:
        logger.warning("game mode: restore verification failed", exc_info=True)
    try:
        from .metrics import snapshot
        snap = snapshot(system)
        journal.data["metrics_after"] = snap
        history_data["metrics_after"] = snap
        journal.save()
    except Exception:
        logger.debug("game mode: metrics snapshot failed", exc_info=True)
    if failed:
        if force:
            for f in failed:
                label = f.get("label") or f.get("path") or f.get("name") or str(f)
                say(WARN, f"Force OFF: discarded unrecoverable change ({label})")
            history_error = journal.finish(report, restored=len(validated) - len(failed))
            if history_error:
                say(WARN, history_error)
            say(OK, "Game Mode Forced OFF: remaining unrecoverable changes cleared from journal.")
        else:
            journal.data["actions"] = [e for e in journal.actions if e in failed]
            journal.save()
            say(BAD, f"Recovery incomplete: {len(failed)} change(s) could not be put back -- "
                     "Game Mode stays ON so OFF can be tried again (for example as administrator)")
            _history_end(journal, history_data, report, say, complete=False,
                         restored=len(validated) - len(failed))
    else:
        history_error = journal.finish(report, restored=len(validated))
        if history_error:
            say(WARN, history_error)
    if resource_tracker is not None:
        try:
            resource_tracker.cleanup()
        except Exception as exc:
            say(WARN, f"Resource tracker cleanup: {exc}")
    elif getattr(system, "_resource_tracker", None):
        try:
            system._resource_tracker.cleanup()
        except Exception as exc:
            logger.debug("Could not cleanup system resource tracker: %s", exc)
    return report


def _valid_registry(e: dict) -> bool:
    allowed = {
        ("HKCU", GAMEBAR_KEY, "AutoGameModeEnabled"),
        ("HKCU", GAMEBAR_KEY, "AllowAutoGameMode"),
        ("HKLM", MAINTENANCE_KEY, "MaintenanceDisabled"),
        ("HKCU", THEMES_KEY, "EnableTransparency"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "GPU Priority"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Priority"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Scheduling Category"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "SFIO Priority"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Psched", "NonBestEffortLimit"),
        ("HKCU", r"System\GameConfigStore", "GameDVR_Enabled"),
        ("HKCU", r"System\GameConfigStore", "GameDVR_FSEBehaviorMode"),
        ("HKCU", r"System\GameConfigStore", "GameDVR_HonorUserFSEBehaviorMode"),
        ("HKCU", r"System\GameConfigStore", "GameDVR_DXGIHonorFSEWindowsCompatible"),
        ("HKCU", r"System\GameConfigStore", "GameDVR_EFSEFeatureFlags"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "HistoricalCaptureEnabled"),
    }
    triple = (e.get("hive"), e.get("path"), e.get("name"))
    if not all(isinstance(x, str) for x in triple):
        return False
    allowed_lower = {(h.lower(), p.lower(), n.lower()) for h, p, n in allowed}
    triple_lower = (e.get("hive", "").lower(), e.get("path", "").lower(), e.get("name", "").lower())
    is_tcp = (e.get("hive", "").upper() == "HKLM"
              and isinstance(e.get("path"), str)
              and e.get("path", "").lower().startswith(r"system\currentcontrolset\services\tcpip\parameters\interfaces\{")
              and e.get("name", "").lower() in ("tcpackfrequency", "tcpnodelay"))
    is_gpu_pref = (e.get("hive", "").upper() == "HKCU"
                   and e.get("path", "").lower() == r"software\microsoft\directx\usergpupreferences")
    if triple_lower not in allowed_lower and not is_tcp and not is_gpu_pref:
        return False
    if e.get("existed") is False:
        return e.get("value") is None and e.get("type") in (0, REG_SZ, REG_DWORD)
    return (bool(e.get("existed")) is True and isinstance(e.get("value"), (int, str))
            and e.get("type") in (REG_SZ, REG_DWORD))


def _valid_entry(system, e) -> bool:
    """User-writable recovery data must never grant arbitrary elevated writes."""
    if not isinstance(e, dict) or not isinstance(e.get("kind"), str):
        return False
    kind = e["kind"]
    if kind == "registry":
        return _valid_registry(e)
    if kind == "service_stop":
        return isinstance(e.get("name"), str) and catalog.service_spec(e["name"]) is not None
    if kind == "service_start":
        return e.get("name") == catalog.VCACHE_SERVICE
    if kind == "task":
        return isinstance(e.get("path"), str) and catalog.task_spec(e["path"]) is not None
    if kind == "plan":
        before = e.get("before")
        return (isinstance(before, str) and re.fullmatch(
            r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", before) is not None
                and (before in system.plans() if hasattr(system, "plans") and system.plans() else True))
    if kind == "priority":
        return type(e.get("before")) is int and e["before"] in PRIORITY_NAMES
    if kind == "io_priority":
        return type(e.get("before")) is int and e["before"] in (0, 1, 2, 3)
    if kind == "memory_priority":
        return type(e.get("before")) is int and e["before"] in (1, 2, 3, 4, 5)
    if kind == "power_setting":
        return (isinstance(e.get("scheme"), str) and isinstance(e.get("subgroup"), str)
                and isinstance(e.get("setting"), str) and type(e.get("before")) is int)
    if kind == "timer_resolution":
        return type(e.get("period_100ns")) is int and e["period_100ns"] > 0
    if kind == "affinity":
        return (type(e.get("before")) is int and type(e.get("after")) is int
                and 0 < e["before"] and 0 < e["after"])
    if kind == "power_throttling":
        return type(e.get("before")) is bool and type(e.get("after")) is bool
    if kind == "app_close":
        path, aumid = e.get("path", ""), e.get("aumid")
        return (isinstance(path, str) and (not path or os.path.isabs(path))
                and (aumid in (None, "") or (isinstance(aumid, str)
                     and re.fullmatch(r"[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+", aumid) is not None)))
    return kind in ("animations", "explorer_restart")


def _restore_priority(system, e, say, ctx) -> bool:
    """Counted per program; exited processes and subsequent user changes resolve it."""
    if not system.alive(e["pid"], e["create_time"]):
        return True
    current = system.priority(e["pid"])
    if current is None:
        say(BAD, f"{e['exe']} ({e['pid']}): priority unreadable -- restore can be retried")
        return False
    if current != e.get("after", BELOW_NORMAL):
        say(INFO, f"{e['exe']} ({e['pid']}): priority changed since -- left as it is")
        return True
    if not system.alive(e["pid"], e["create_time"]):
        return True
    error = system.set_priority(e["pid"], e["before"])
    if error:
        if not system.alive(e["pid"], e["create_time"]):
            return True
        say(BAD, f"{e['exe']} ({e['pid']}): priority not restored ({error})")
        return False
    key = (e["exe"], PRIORITY_NAMES[e["before"]])
    ctx["priority"][key] = ctx["priority"].get(key, 0) + 1
    return True


def _say_priorities(ctx: dict, say) -> None:
    for (exe, name), count in sorted(ctx["priority"].items()):
        say(OK, f"{exe}: {count} process(es) back to {name} priority")
    ctx["priority"].clear()


def _restore_app(system, e, say, ctx) -> bool:
    running = any(p.name.lower() == e["exe"] for p in system.processes())
    if not e.get("done") and running:
        return True                           # the close never happened
    if not e.get("reopen"):
        why = "it ran elevated" if e.get("was_elevated") else "Windows starts it again when needed"
        say(INFO, f"{e['label']}: not reopened ({why})")
        return True
    if running:
        say(OK, f"{e['label']}: already running again")
        return True
    # Minimized or in the tray before Game Mode: back the same way, not in front.
    quiet = e.get("window") in ("minimized", "hidden")
    if e.get("aumid"):
        error = system.launch_aumid(e["aumid"], quiet=True) if quiet else system.launch_aumid(e["aumid"])
    elif quiet:
        error = system.launch(e["path"], e.get("args", ""), e.get("cwd", ""), quiet=True)
    else:
        error = system.launch(e["path"], e.get("args", ""), e.get("cwd", ""))
    if error:
        say(BAD, f"{e['label']}: could not reopen ({error})")
        return False
    ctx["reopened"].append((e["exe"], e["label"]))
    if quiet:
        ctx.setdefault("quiet", []).append(e["exe"])
    return True


def _restore_affinity(system, e, say, _ctx) -> bool:
    if not system.alive(e["pid"], e["create_time"]):
        return True
    current = getattr(system, "get_affinity", lambda _pid: None)(e["pid"])
    if not system.alive(e["pid"], e["create_time"]):
        return True
    if current is None:
        say(INFO, f"{e['exe']} ({e['pid']}): affinity unreadable -- left as it is")
        return True
    if current != e.get("after"):
        say(INFO, f"{e['exe']} ({e['pid']}): affinity changed since -- left as it is")
        return True
    error = getattr(system, "set_affinity", lambda _p, _m: "unsupported")(
        e["pid"], e["before"])
    if error:
        if not system.alive(e["pid"], e["create_time"]):
            return True
        say(BAD, f"{e['exe']} ({e['pid']}): affinity not restored ({error})")
        return False
    say(OK, f"{e['exe']}: affinity restored")
    return True


def _restore_power_throttling(system, e, say, _ctx) -> bool:
    if not system.alive(e["pid"], e["create_time"]):
        return True
    current = getattr(system, "power_throttling", lambda _pid: None)(e["pid"])
    if not system.alive(e["pid"], e["create_time"]):
        return True
    if current is None:
        say(INFO, f"{e['exe']} ({e['pid']}): throttling state unreadable -- left as it is")
        return True
    if current != e.get("after"):
        say(INFO, f"{e['exe']} ({e['pid']}): throttling changed since -- left as it is")
        return True
    error = getattr(system, "set_power_throttling", lambda _p, _e: "unsupported")(
        e["pid"], bool(e["before"]))
    if error:
        if not system.alive(e["pid"], e["create_time"]):
            return True
        say(BAD, f"{e['exe']} ({e['pid']}): throttling not restored ({error})")
        return False
    say(OK, f"{e['exe']}: power throttling restored")
    return True


def _restore_service_stop(system, e, say, _ctx) -> bool:
    """It WAS running (only running services are recorded): make it run."""
    label = e.get("label") or e["name"]
    state = system.service(e["name"])
    if state is None:
        say(WARN, f"{label}: no longer installed")
        return True
    if state.running is None:
        say(BAD, f"{label}: state unreadable ({state.error})")
        return False
    if state.running:
        say(OK, f"{label}: already running")
        return True
    if state.start_type == "Disabled":
        say(WARN, f"{label}: was running, but is now Disabled -- left alone")
        return True
    error = system.start_service(e["name"])
    say(BAD if error else OK, f"{label}: " + (f"not restarted ({error})" if error
                                             else "running again"))
    return not error


def _restore_service_start(system, e, say, _ctx) -> bool:
    """Return the optimizer to STOPPED, including an interrupted start."""
    state = system.service(e["name"])
    if state is None or state.running is False:
        return True
    if state.running is None:
        say(BAD, f"AMD 3D V-Cache optimizer: state unreadable ({state.error})")
        return False
    error = system.stop_service(e["name"])
    say(BAD if error else OK, "AMD 3D V-Cache optimizer: " + (f"not stopped again ({error})" if error
                                                               else "stopped again, as it was"))
    return not error


def _restore_registry(system, e, say, _ctx) -> bool:
    hive = e.get("hive", "HKCU")
    label = e.get("label") or f"Windows Game Mode setting {e['name']}"
    exists, value, kind = system.reg_get(e["path"], e["name"], hive)
    if exists is None:
        say(BAD, f"{label}: registry unreadable -- restore can be retried")
        return False
    if exists == bool(e.get("existed")) and (not exists or (value == e["value"] and kind == e["type"])):
        say(OK, f"{label}: already restored")
        return True
    if e.get("existed"):
        error = system.reg_set(e["path"], e["name"], e["value"], e["type"], hive)
    else:
        error = system.reg_delete(e["path"], e["name"], hive)
    if e.get("broadcast"):
        system.broadcast_setting_change(e["broadcast"])
    exists, value, kind = system.reg_get(e["path"], e["name"], hive)
    back = (exists is not None and exists == bool(e.get("existed"))) and (not exists or (value == e["value"] and kind == e["type"]))
    if error or not back:
        say(BAD, f"{label}: not restored ({error or ('registry unreadable' if exists is None else 'read-back differs')})")
    else:
        say(OK, f"{label}: back to " + (str(e["value"]) if e.get("existed") else "not set"))
    return not error and back


def _restore_task(system, e, say, ctx) -> bool:
    """Every task recorded was ENABLED before; counted, only problems said."""
    if system.task_enabled(e["path"]) is True:
        ctx["tasks"] += 1
        return True
    error = system.set_task_enabled(e["path"], True)
    if error and ("task not found" in str(error).lower() or "0x80070002" in str(error) or "-2147024894" in str(error)):
        say(INFO, f"Scheduled task {e['path']}: task no longer exists in Windows (skipped)")
        ctx["tasks"] += 1
        return True
    if error:
        say(BAD, f"Scheduled task {e['path']}: not enabled again ({error})")
    else:
        ctx["tasks"] += 1
    return not error


def _restore_animations(system, e, say, _ctx) -> bool:
    if system.animations() == bool(e["before"]):
        say(OK, "Window animations already restored")
        return True
    error = system.set_animations(bool(e["before"]))
    back = system.animations() == bool(e["before"])
    if error or not back:
        say(BAD, f"Window animations: not restored ({error or 'read-back differs'})")
    else:
        say(OK, "Window animations back on")
    return not error and back


def _restore_plan(system, e, say, _ctx) -> bool:
    name = e.get("before_name") or e["before"]
    if system.active_plan() == e["before"]:
        say(OK, f"Power plan already back to {name}")
        return True
    error = system.set_plan(e["before"])
    back = system.active_plan() == e["before"]
    if error or not back:
        say(BAD, f"Power plan: not restored to {name} ({error or 'read-back differs'})")
    else:
        say(OK, f"Power plan back to {name}")
    return not error and back


def _restore_io_priority(system, e, say, _ctx) -> bool:
    if not system.alive(e["pid"], e["create_time"]):
        return True
    current = getattr(system, "io_priority", lambda _pid: None)(e["pid"])
    if not system.alive(e["pid"], e["create_time"]):
        return True
    if current is None:
        say(INFO, f"{e['exe']} ({e['pid']}): I/O priority unreadable -- left as it is")
        return True
    if current != e.get("after"):
        say(INFO, f"{e['exe']} ({e['pid']}): I/O priority changed since -- left as it is")
        return True
    error = getattr(system, "set_io_priority", lambda _p, _v: "unsupported")(e["pid"], e["before"])
    if error:
        if not system.alive(e["pid"], e["create_time"]):
            return True
        say(BAD, f"{e['exe']} ({e['pid']}): I/O priority not restored ({error})")
        return False
    from .system import IO_PRIORITY_NAMES
    say(OK, f"{e['exe']}: I/O priority back to {IO_PRIORITY_NAMES.get(e['before'], e['before'])}")
    return True


def _restore_timer_resolution(system, e, say, _ctx) -> bool:
    period = e.get("period_100ns", 5000)
    error = getattr(system, "cancel_timer_resolution", lambda _p: None)(period)
    if error and "0xc0000245" in error.lower():
        error = None  # STATUS_TIMER_RESOLUTION_NOT_SET: already released by OS or prior process
    if error:
        say(BAD, f"Timer resolution: not restored ({error})")
        return False
    say(OK, "High-resolution timer released")
    return True


def _restore_explorer(_system, e, say, _ctx) -> bool:
    if e.get("done"):
        say(OK, "Explorer was restarted fresh during Game Mode -- nothing to put back")
    return True


def _restore_memory_priority(system, e, say, _ctx) -> bool:
    if not system.alive(e["pid"], e["create_time"]):
        return True
    current = getattr(system, "memory_priority", lambda _pid: None)(e["pid"])
    if not system.alive(e["pid"], e["create_time"]):
        return True
    if current is None or current != e.get("after"):
        return True
    error = getattr(system, "set_memory_priority", lambda _p, _v: "unsupported")(e["pid"], e["before"])
    if error:
        if not system.alive(e["pid"], e["create_time"]):
            return True
        say(BAD, f"{e['exe']} ({e['pid']}): memory priority not restored ({error})")
        return False
    say(OK, f"{e['exe']}: memory priority restored")
    return True


def _restore_power_setting(system, e, say, _ctx) -> bool:
    setter = getattr(system, "set_power_ac", None)
    if not callable(setter):
        return True
    label = e.get("label") or e.get("setting") or "Power setting"
    error = setter(e["scheme"], e["subgroup"], e["setting"], e["before"])
    if error:
        say(BAD, f"{label}: not restored ({error})")
        return False
    say(OK, f"{label}: restored to {e['before']}")
    return True


_RESTORE = {"explorer_restart": _restore_explorer, "priority": _restore_priority,
            "io_priority": _restore_io_priority, "memory_priority": _restore_memory_priority,
            "power_setting": _restore_power_setting,
            "timer_resolution": _restore_timer_resolution,
            "app_close": _restore_app,
            "service_stop": _restore_service_stop, "service_start": _restore_service_start,
            "registry": _restore_registry, "plan": _restore_plan, "task": _restore_task,
            "animations": _restore_animations,
            "affinity": _restore_affinity,
            "power_throttling": _restore_power_throttling}


def _verify_reopened(system, reopened, say, settle: float) -> Set[str]:
    deadline = time.monotonic() + settle
    pending = dict(reopened)
    while pending and time.monotonic() < deadline:
        running = {p.name.lower() for p in system.processes()}
        for exe in [x for x in pending if x in running]:
            say(OK, f"{pending.pop(exe)}: reopened")
        if pending:
            time.sleep(0.5)
    for label in pending.values():
        say(WARN, f"{label}: asked to reopen, not seen running within {int(settle)} s")
    return set(pending)
