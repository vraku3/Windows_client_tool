"""Game Mode -- the Qt side of `engine/`.

Two buttons: Game Mode ON applies what is ticked under "What it changes"
(journaled first, see `engine/journal.py`); Game Mode OFF puts back exactly
what the journal recorded and reads it back. "Recommendations" is advice
for this PC, computed from what was read. While Game Mode is on and this app
is open, the PC is kept awake and the background-download services Windows
restarts on its own are stopped again every minute. The module owns that
timer, so it runs whichever tab is on screen.
"""
from __future__ import annotations

from ui.help.debloat_widgets import explain
from . import help_text as help_info

import ctypes
import datetime
import json
import logging
import os
import textwrap
import time
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (QCheckBox, QHBoxLayout, QHeaderView, QLabel,
                             QLineEdit, QPlainTextEdit, QPushButton, QTabWidget,
                             QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.semantic_colors import chrome, semantic
from core.table_ui import set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from ui.error_banner import ErrorBanner

from .engine import (advice, catalog, game_config, game_library,
                     metrics, preflight_guard, session, session_control)
from .engine.journal import Journal
from .engine.system import WinSystem

logger = logging.getLogger(__name__)

CONFIG_KEY = "modules.game_mode.choices"
LIVE_MS = 5_000
ENFORCE_MS = 60_000
_ES_CONTINUOUS, _ES_SYSTEM, _ES_DISPLAY = 0x80000000, 0x00000001, 0x00000002
_LEVEL_COLOR = {session.OK: "success", session.INFO: "info", session.WARN: "warning",
                session.BAD: "error", advice.GOOD: "success", advice.ACT: "error",
                advice.UNKNOWN: "warning"}
_LEVEL_WORD = {advice.ACT: "Do this", advice.WARN: "Check", advice.UNKNOWN: "Unknown",
               advice.INFO: "Note", advice.GOOD: "OK"}


def _session_id() -> int:
    sid = ctypes.c_uint(0)
    ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid))
    return int(sid.value)


def _keep_awake(on: bool) -> None:
    """While Game Mode is on: no sleep, no screen-off (a controller game sends
    no keyboard input). Cleared on OFF, and by Windows when this app exits."""
    flags = _ES_CONTINUOUS | (_ES_SYSTEM | _ES_DISPLAY if on else 0)
    ctypes.windll.kernel32.SetThreadExecutionState(flags)


class GameModeModule(BaseModule):
    name = "Game Mode"
    icon = "🎮"
    description = "Recommendations for gaming on this PC, and a reversible Game Mode ON / OFF"
    group = ModuleGroup.OPTIMIZE
    requires_admin = False

    def __init__(self) -> None:
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._system = WinSystem()
        self._journal = Journal()
        from core.resource_tracker import ResourceTracker
        self._tracker = ResourceTracker(base_dir=self._journal.folder)
        from PyQt6.QtCore import QThreadPool
        self._pool = QThreadPool()
        self._pool.setMaxThreadCount(4)
        self._choices = session.Choices()
        self._busy = False
        self._preflight_worker = None
        self._preflight_dialog = None
        self._loaded = False
        self._groups: List[session.AppGroup] = []
        self._procs: list = []
        self._enforce_timer: Optional[QTimer] = None
        self._enforce_worker: Optional[Worker] = None
        self._off_pending = False
        self._recovery_message = ""
        self._live_timer: Optional[QTimer] = None
        # The enforce timer starts in on_start when Game Mode was left ON, so
        # its log lines can arrive before the pane is ever built: the widgets
        # are None until then and the lines wait in _pending_log.
        self._log: Optional[QPlainTextEdit] = None
        self._state = self._numbers = self._banner = None
        self._advice = self._advice_status = self._estimate = None
        self._pending_log: List[str] = []
        self._optimise_tab = None
        self._history_tab = None
        self._session_tab = None
        self._wave_metrics_tab = None
        self._settings = game_config.GameSettings()
        self._pause = session_control.PauseState()
        self._saw_game = False
        self._last_game_seen = None
        self._schedule_active = False
        self._auto_started = False
        self._monitor_timer: Optional[QTimer] = None

    # ---- lifecycle ----------------------------------------------------------------------------
    def on_start(self, app) -> None:
        self.app = app
        config = getattr(app, "config", None)
        self._choices = session.choices_from_config(config.get(CONFIG_KEY, None) if config else None)
        self._settings = game_config.load_settings(config)
        game_config.save_settings(config, self._settings)
        self._apply_settings_to_choices()
        bus = getattr(app, "event_bus", None)
        if bus is not None:
            from core.events import GAME_MODE_COMMAND
            bus.subscribe(GAME_MODE_COMMAND, self._on_command)
        if self._journal.load():
            self._start_enforcing()
        if self._monitor_timer is None:
            self._monitor_timer = QTimer()
            self._monitor_timer.timeout.connect(self._monitor_tick)
        self._monitor_timer.start(60_000)

    def get_refresh_interval(self):
        return None

    def on_activate(self) -> None:
        if not self._loaded:
            self._loaded = True
            self._refresh_all()
        if self._live_timer is None:
            self._live_timer = QTimer()
            self._live_timer.timeout.connect(self._live_tick)
        self._live_timer.start(LIVE_MS)

    def on_deactivate(self) -> None:
        self._cancel_preflight()
        if self._live_timer is not None:
            self._live_timer.stop()

    def _live_tick(self) -> None:
        """The handle count, every few seconds, while the pane is on screen
        (one NtQuerySystemInformation call -- milliseconds)."""
        if self._busy or not widget_is_valid(self._numbers):
            return
        try:
            procs = self._system.processes()
        except OSError as error:
            logger.warning("game mode: live count unreadable: %s", error)
            return
        self._show_state(session.total_handles(procs), len(procs))
        lbl = getattr(self, "_metrics_lbl", None)
        if lbl is not None and widget_is_valid(lbl):
            try:
                snap = metrics.snapshot(self._system)
                parts = []
                if snap.get("ram_percent") is not None:
                    parts.append(f"RAM {snap['ram_percent']:.0f}%")
                if snap.get("cpu_percent") is not None:
                    parts.append(f"CPU {snap['cpu_percent']:.0f}%")
                if parts:
                    lbl.setText("   ".join(parts))
            except Exception:
                logger.debug("game mode: metrics snapshot unreadable", exc_info=True)

    def on_stop(self) -> None:
        self._cancel_preflight()
        if self._optimise_tab is not None:
            self._optimise_tab.cancel()
        if self._live_timer is not None:
            self._live_timer.stop()
        if self._enforce_timer is not None:
            self._enforce_timer.stop()
        if self._monitor_timer is not None:
            self._monitor_timer.stop()
        if hasattr(self, "_wave_metrics_tab") and self._wave_metrics_tab is not None:
            if hasattr(self._wave_metrics_tab, "cancel"):
                self._wave_metrics_tab.cancel()
        if hasattr(self, "_pool") and self._pool is not None:
            self._pool.waitForDone(1500)
        if hasattr(self, "_tracker") and self._tracker is not None:
            self._tracker.cleanup()
        _keep_awake(False)
        self.cancel_all_workers()

    def _config(self):
        return getattr(getattr(self, "app", None), "config", None)

    def _apply_settings_to(self, choices) -> None:
        settings = self._settings
        choices.protected = set(game_config.load_protected(self._config()))
        choices.protected_publishers = set(
            self._config().get("modules.game_mode.protected_publishers", [])
            if self._config() is not None else [])
        choices.bound_game = settings.bound_game
        choices.priority_boost = settings.priority_boost
        choices.force_close = settings.force_close
        choices.close_grace_s = settings.close_grace_s
        choices.affinity_mode = settings.affinity_mode
        choices.disable_power_throttling = settings.disable_power_throttling
        choices.priority_separation = settings.priority_separation
        choices.system_responsiveness = settings.system_responsiveness
        choices.game_io_priority = settings.game_io_priority
        choices.lower_apps_io_priority = settings.lower_apps_io_priority
        choices.high_resolution_timer = settings.high_resolution_timer
        choices.low_latency_network = settings.low_latency_network
        choices.max_mmcss = settings.max_mmcss
        choices.trim_background_memory = settings.trim_background_memory
        choices.suppress_game_dvr = settings.suppress_game_dvr
        choices.prefer_discrete_gpu = settings.prefer_discrete_gpu

    def _apply_settings_to_choices(self) -> None:
        self._apply_settings_to(self._choices)

    def _apply_profile_settings(self, data) -> None:
        """Profiles carry their own tuning; adopt it before applying choices."""
        for field in ("priority_boost", "force_close", "close_grace_s", "affinity_mode",
                      "disable_power_throttling", "priority_separation",
                      "system_responsiveness", "game_io_priority", "lower_apps_io_priority",
                      "high_resolution_timer", "low_latency_network", "max_mmcss",
                      "trim_background_memory", "suppress_game_dvr", "prefer_discrete_gpu"):
            if field in data:
                setattr(self._settings, field, data[field])
        self._settings = self._settings.normalized()
        self._apply_settings_to_choices()
        self._save_settings()

    def _save_settings(self) -> None:
        config = self._config()
        game_config.save_settings(config, self._settings)
        self._apply_settings_to_choices()
        self._save_choices()
        if config is not None:
            config.save()

    def _notify(self, title: str, message: str, icon: str = "info") -> None:
        if not self._settings.notifications:
            return
        bus = getattr(getattr(self, "app", None), "event_bus", None)
        if bus is None:
            return
        from core.events import NOTIFY_BALLOON, BalloonNotifyData
        bus.publish(NOTIFY_BALLOON, BalloonNotifyData(title, message, icon))

    def _on_command(self, data) -> None:
        command = getattr(data, "command", data)
        if command == "on":
            self._turn_on()
        elif command == "off":
            self._turn_off()
        elif command == "toggle":
            if self._journal.active:
                self._turn_off()
            else:
                self._turn_on()
        elif command == "pause":
            minutes = int(getattr(data, "minutes", 30) or 30)
            self._pause_enforcement(minutes)

    def _pause_enforcement(self, minutes: int) -> None:
        if minutes <= 0:
            self._pause = session_control.PauseState(until=0.0)
            if self._session_tab is not None:
                self._session_tab.refresh()
            self._append(f"{session.INFO}\tEnforcement resumed.")
            return
        self._pause = session_control.PauseState(until=time.time() + minutes * 60)
        if self._session_tab is not None:
            self._session_tab.refresh()
        self._append(f"{session.INFO}\tEnforcement paused for {minutes} minute(s).")

    def _auto_on(self, profile: str = "") -> None:
        if self._journal.active or self._busy:
            return
        if not profile and self._settings.bound_game:
            profile = game_config.load_bindings(self._config()).get(
                self._settings.bound_game, "")
        choices = self._choices
        if profile:
            saved = game_config.load_profiles(self._config()).get(profile)
            if saved:
                self._apply_profile_settings(saved)
                choices = session.choices_from_config(saved)
                self._apply_settings_to(choices)
        try:
            from core.operation_lock import active_owner
            owner = active_owner()
        except Exception:
            logger.warning("_auto_on: falling back after an error", exc_info=True)
            owner = None
        if owner:
            self._append(f"{session.WARN}\tAuto-ON skipped: {owner} is running.")
            return
        system, journal, own, sid = self._system, self._journal, os.getpid(), _session_id()
        settings = self._settings

        def work(w):
            if settings.restore_point:
                from core.system_restore import create_restore_point
                w.signals.log_line.emit(f"{session.INFO}\tCreating a restore point before auto-ON...")
                ok, _out = create_restore_point("Windows Client Tool - Game Mode auto-ON")
                if not ok:
                    raise RuntimeError("Game Mode auto-ON refused: the restore point could not be created.")
            def log(level, text):
                w.signals.log_line.emit(f"{level}\t{text}")

            return session.turn_on(system, choices, journal, log, own, sid,
                                   getattr(self, "_tracker", None))

        self._append(f"{session.INFO}\tAuto-ON starting ({profile or 'current choices'}).")
        self._auto_started = True
        self._saw_game = False
        self._last_game_seen = None
        self._busy = True
        self._show_state()
        self._run(work, self._on_done)
        self._notify("Game Mode", "Game Mode turned ON automatically.")

    def _navigate_to(self, module_name: str) -> None:
        """Optimise OS's "Open in App Buster": App Buster does the removal."""
        bus = getattr(getattr(self, "app", None), "event_bus", None)
        if bus is None:
            return
        from core.events import NAV_REQUEST_MODULE, NavRequestData
        bus.publish(NAV_REQUEST_MODULE, NavRequestData(module_name=module_name))

    def _save_choices(self) -> None:
        config = getattr(getattr(self, "app", None), "config", None)
        if config is not None:
            config.set(CONFIG_KEY, self._choices.to_config())

    # ---- layout -------------------------------------------------------------------------------
    def create_widget(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.addLayout(self._build_header(w))
        self._banner = ErrorBanner("", w)
        self._banner.hide()
        lay.addWidget(self._banner)
        self._tabs = QTabWidget(w)
        self._tabs.addTab(self._build_advice(w), "Recommendations")
        self._tabs.addTab(self._build_choices(w), "What Game Mode changes")
        self._log = QPlainTextEdit(w)
        self._log.setReadOnly(True)
        set_role(self._log, "iseConsole")
        for line in self._pending_log:
            self._log.appendPlainText(line)
        self._pending_log = []
        log_page = QWidget(w)
        log_layout = QVBoxLayout(log_page)
        log_layout.addWidget(self._log)
        self._tabs.addTab(log_page, "Log")
        from .session_tab import SessionTab
        self._session_tab = SessionTab(self, w)
        self._tabs.addTab(self._session_tab, "Session")
        from .optimise_tab import OptimiseTab
        self._optimise_tab = OptimiseTab(lambda: self.app.thread_pool, w, host_busy=lambda: self._busy,
                                         busy_changed=self._show_state, navigate=self._navigate_to)
        self._tabs.addTab(self._optimise_tab, "Optimise OS")
        from .history_tab import HistoryTab
        self._history_tab = HistoryTab(self._journal.folder, w, host=self)
        self._tabs.addTab(self._history_tab, "History")
        from .wave_metrics_tab import WaveMetricsTab
        self._wave_metrics_tab = WaveMetricsTab(self, w)
        self._tabs.addTab(self._wave_metrics_tab, "Wave Metrics")
        self._tabs.currentChanged.connect(self._tab_changed)
        lay.addWidget(self._tabs, 1)
        self._widget = w
        self._state.setToolTip("ON means this app has an active recorded Game Mode session; OFF means no active session. Unresolved recovery entries keep it ON so OFF can retry.")
        self._estimate.setToolTip("Estimated handle reduction from the selected running programs and their helpers. This is not a promised frame-rate or memory improvement.")
        self._show_state()
        if self._journal.active:
            age = session.session_age(self._journal)
            if age is None or age <= session.LONG_SESSION_S:
                self._show_error(f"Game Mode is still {session.age_text(self._journal)} -- this app "
                                 "was closed while it was on. Game Mode OFF restores the changes.")
        explain(w, help_info.CONTROLS, help_info.HEADERS, help_info.PANES, help_info.INTRO)
        return w

    def _tab_changed(self, index: int) -> None:
        if self._history_tab is not None and self._tabs.widget(index) is self._history_tab:
            self._history_tab.activate()
        if self._session_tab is not None and self._tabs.widget(index) is self._session_tab:
            self._session_tab.refresh()
        if self._wave_metrics_tab is not None and self._tabs.widget(index) is self._wave_metrics_tab:
            self._wave_metrics_tab.activate()

    def _build_header(self, parent: QWidget) -> QHBoxLayout:
        row = QHBoxLayout()
        col = QVBoxLayout()
        self._state = QLabel(parent)
        set_role(self._state, "sectionTitle")
        self._numbers = QLabel(parent)
        set_role(self._numbers, "statusInfo")
        col.addWidget(self._state)
        col.addWidget(self._numbers)
        row.addLayout(col, 1)
        self._on_btn = QPushButton("Game Mode ON", parent)
        set_role(self._on_btn, "accentButton")
        self._on_btn.setMinimumSize(160, 40)
        self._on_btn.clicked.connect(self._turn_on)
        self._off_btn = QPushButton("Game Mode OFF", parent)
        self._off_btn.setMinimumSize(160, 40)
        self._off_btn.clicked.connect(lambda: self._turn_off(force=False))
        self._force_off_btn = QPushButton("Force OFF", parent)
        self._force_off_btn.setMinimumSize(120, 40)
        set_role(self._force_off_btn, "dangerButton")
        self._force_off_btn.setToolTip("Force Game Mode OFF immediately, cancelling any active tasks and clearing the journal.")
        self._force_off_btn.clicked.connect(lambda: self._turn_off(force=True))
        self._force_off_btn.setVisible(False)
        row.addWidget(self._on_btn)
        row.addWidget(self._off_btn)
        row.addWidget(self._force_off_btn)
        return row

    def _build_advice(self, parent: QWidget) -> QWidget:
        page = QWidget(parent)
        lay = QVBoxLayout(page)
        top = QHBoxLayout()
        self._advice_status = QLabel("Reading this PC…", page)
        set_role(self._advice_status, "statusInfo")
        refresh = QPushButton("Refresh", page)
        refresh.clicked.connect(self._refresh_all)
        top.addWidget(self._advice_status, 1)
        top.addWidget(refresh)
        lay.addLayout(top)
        self._advice = QTreeWidget(page)
        self._advice.setHeaderLabels(["", "Finding", "What to do"])
        self._advice.setRootIsDecorated(False)
        self._advice.setWordWrap(True)
        self._advice.setTextElideMode(Qt.TextElideMode.ElideNone)
        self._advice.setAlternatingRowColors(True)
        head = self._advice.header()
        head.setStretchLastSection(False)
        head.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        head.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        head.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self._advice.setColumnWidth(0, 40)
        self._advice.setColumnWidth(1, 300)
        self._advice.setColumnWidth(2, 360)
        lay.addWidget(self._advice, 1)
        return page

    def _build_choices(self, parent: QWidget) -> QWidget:
        page = QWidget(parent)
        lay = QVBoxLayout(page)
        presets = QHBoxLayout()
        self._rec_btn = QPushButton("Recommended", page)
        self._rec_btn.setToolTip("Updaters, sync, indexing and telemetry stopped; your browsers, "
                                 "chat and editors stay open at a lower priority.")
        self._rec_btn.setToolTip(self._rec_btn.toolTip() + " This selects choices only; ON previews and asks first. OFF restores only recorded changes.")
        self._rec_btn.clicked.connect(lambda: self._apply_preset(catalog.REC))
        self._max_btn = QPushButton("Maximum", page)
        self._max_btn.setToolTip("Everything Recommended does, plus catalogued browsers, chat and "
                                 "work apps closed, more Windows background services stopped, "
                                 "transparency and animations off. Unknown programs stay unticked; "
                                 "Explorer restarts only if you tick it.")
        self._max_btn.setToolTip(self._max_btn.toolTip() + " This selects choices only; ON asks first and may end unsaved programs after eight seconds. OFF restores only recorded changes.")
        self._max_btn.clicked.connect(lambda: self._apply_preset(catalog.MAX))
        self._estimate = QLabel(page)
        set_role(self._estimate, "statusInfo")
        presets.addWidget(QLabel("Preset:", page))
        presets.addWidget(self._rec_btn)
        presets.addWidget(self._max_btn)
        presets.addWidget(self._estimate, 1)
        lay.addLayout(presets)
        self._plan_cb = QCheckBox(page)
        self._gamebar_cb = QCheckBox("Turn on Windows' own Game Mode setting (Settings > Gaming)", page)
        self._vcache_cb = QCheckBox("Start the AMD 3D V-Cache optimizer service if it is stopped", page)
        self._maint_cb = QCheckBox("Pause Windows Automatic Maintenance (defrag, scans, maintenance "
                                   "updates)", page)
        self._tasks_cb = QCheckBox("Pause scheduled updater and maintenance tasks (Google, Edge, "
                                   "Brave, OneDrive, Office updates; defrag; telemetry)", page)
        self._visuals_cb = QCheckBox("Transparency and window animations off", page)
        self._explorer_cb = QCheckBox("Restart Explorer (interrupts copies in progress in File Explorer "
                                      "and closes folder windows)", page)
        self._lower_cb = QCheckBox("Apps left open (browsers, chat, editors) run at Below Normal "
                                   "priority while Game Mode is on", page)
        self._flag_boxes = {"plan": self._plan_cb, "gamebar": self._gamebar_cb,
                            "vcache": self._vcache_cb, "maintenance": self._maint_cb,
                            "tasks": self._tasks_cb, "visuals": self._visuals_cb,
                            "explorer": self._explorer_cb, "lower": self._lower_cb}
        for attr, cb in self._flag_boxes.items():
            cb.setToolTip(help_info.FLAGS[attr])
            cb.setChecked(getattr(self._choices, attr))
            cb.toggled.connect(lambda on, a=attr: self._flag(a, on))
            lay.addWidget(cb)
        note = QLabel("Services are only STOPPED -- their startup type is never changed, so a "
                      "restart brings them back by itself. Apps are closed politely and ended "
                      "after 8 s if they do not close; Game Mode OFF reopens them as you, not as "
                      "administrator. Security software is never touched.", page)
        note.setWordWrap(True)
        set_role(note, "muted")
        lay.addWidget(note)
        self._svc_tree = self._checked_tree(page, ["Stop", "Service", "Now", "Why"])
        self._svc_tree.itemChanged.connect(self._svc_toggled)
        lay.addWidget(QLabel("Background services", page))
        lay.addWidget(self._svc_tree, 1)
        self._app_tree = self._checked_tree(page, ["Close", "Program", "Handles", "While playing"])
        self._app_tree.itemChanged.connect(self._app_toggled)
        lay.addWidget(QLabel("Programs running now", page))
        tools = QHBoxLayout()
        self._app_filter = QLineEdit(page)
        self._app_filter.setPlaceholderText("Filter programs...")
        self._app_filter.textChanged.connect(lambda _t: self._filter_apps())
        self._only_unknown = QCheckBox("Only unknown", page)
        self._only_unknown.toggled.connect(lambda _s: self._filter_apps())
        self._protect_btn = QPushButton("Protect selected", page)
        self._protect_btn.setToolTip(
            "Never close or reopen these programs in any Game Mode session.")
        self._protect_btn.clicked.connect(self._protect_selected)
        tools.addWidget(self._app_filter, 1)
        tools.addWidget(self._only_unknown)
        tools.addWidget(self._protect_btn)
        lay.addLayout(tools)
        lay.addWidget(self._app_tree, 2)
        return page

    @staticmethod
    def _checked_tree(parent: QWidget, headers: List[str]) -> QTreeWidget:
        tree = QTreeWidget(parent)
        tree.setHeaderLabels(headers)
        tree.setRootIsDecorated(False)
        tree.setAlternatingRowColors(True)
        head = tree.header()
        head.setStretchLastSection(False)
        for i in range(len(headers)):
            head.setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
            tree.setColumnWidth(i, 260 if i == 0 else 140)
        return tree

    # ---- reading ------------------------------------------------------------------------------
    def _refresh_all(self) -> None:
        if not widget_is_valid(self._advice_status):
            return
        self._advice_status.setText("Reading this PC…")
        own, sid, system = os.getpid(), _session_id(), self._system

        def work(_w):
            facts = advice.collect(system, own, sid)
            procs = system.processes()
            groups = session.running_apps(procs, sid, own, lambda pid: system.details(pid)[0],
                                          system.fullscreen_pids())
            plan = session.recommended_plan(facts.cpu, system.plans(), facts.vcache_installed)
            states = {spec.name: [(n, system.service(n)) for n in system.service_names(spec.name)]
                      for spec in catalog.SERVICES}
            return facts, groups, plan, states, procs
        w = Worker(work)
        w.signals.result.connect(self._refreshed)
        w.signals.error.connect(lambda err: self._show_error(f"Could not read this PC: {err}"))
        self._start(w)

    def _refreshed(self, payload) -> None:
        if not widget_is_valid(self._advice):
            return
        facts, groups, (plan_guid, plan_why), states, procs = payload
        self._groups, self._procs = groups, procs
        if self._choices.preset in (catalog.REC, catalog.MAX) and not self._journal.active:
            self._choices = session.preset(self._choices.preset, groups)   # follow the catalog
            self._sync_flag_boxes()
            self._save_choices()
        self._fill_advice(advice.findings(facts))
        self._advice_status.setText(f"{facts.cpu}  ·  read {datetime.datetime.now():%H:%M:%S}")
        self._plan_cb.setText("Power plan: " + (f"switch to the one this CPU wants -- {plan_why}"
                                                if plan_guid else f"left alone ({plan_why})"))
        self._vcache_cb.setVisible(facts.vcache_installed)
        self._fill_services(states)
        self._fill_apps(groups)
        self._show_state(facts.handles, facts.processes)
        self._update_estimate()

    def _fill_advice(self, items: List[advice.Finding]) -> None:
        self._advice.clear()
        for f in items:
            # Wrapped here: QTreeWidget sizes a row from its line breaks, not
            # from wrapping at the column width, and cut the detail with "...".
            row = QTreeWidgetItem([_LEVEL_WORD.get(f.level, f.level),
                                   f.title + ("\n" + textwrap.fill(f.detail, 100) if f.detail else ""),
                                   textwrap.fill(f.fix, 90)])
            row.setForeground(0, QColor(semantic(_LEVEL_COLOR.get(f.level, "info"))))
            row.setToolTip(1, f"{f.title}\n\n{f.detail}")
            row.setToolTip(2, f.fix)
            self._advice.addTopLevelItem(row)

    def _fill_services(self, states: Dict[str, list]) -> None:
        self._svc_tree.blockSignals(True)
        self._svc_tree.clear()
        for spec in catalog.SERVICES:
            found = [(n, st) for n, st in states.get(spec.name, []) if st is not None]
            if not found:
                continue                                   # not installed here
            running = [st for _n, st in found if st.running]
            st = running[0] if running else found[0][1]
            now = "unreadable" if st.running is None else ("Running" if st.running else "Stopped")
            row = QTreeWidgetItem(["", spec.label, f"{now} ({st.start_type})" if st.start_type else now,
                                   spec.why])
            row.setToolTip(1, ", ".join(n for n, _st in found))
            row.setData(0, Qt.ItemDataRole.UserRole, spec.name)
            row.setCheckState(0, Qt.CheckState.Checked if spec.name in self._choices.services
                              else Qt.CheckState.Unchecked)
            if not st.running:
                row.setForeground(2, QColor(chrome("text_muted")))
            self._svc_tree.addTopLevelItem(row)
        self._svc_tree.blockSignals(False)

    def _fill_apps(self, groups: List[session.AppGroup]) -> None:
        self._app_tree.blockSignals(True)
        self._app_tree.clear()
        for g in groups:
            ticked = g.exe in self._choices.close
            row = QTreeWidgetItem(["", g.label + (f"  ×{len(g.roots)}" if len(g.roots) > 1 else ""),
                                   f"{g.handles:,}", self._app_plan(g, ticked)])
            row.setData(0, Qt.ItemDataRole.UserRole, g.exe)
            row.setToolTip(1, g.exe + (f"\n{g.spec.why}" if g.spec else ""))
            row.setCheckState(0, Qt.CheckState.Checked if ticked else Qt.CheckState.Unchecked)
            self._app_tree.addTopLevelItem(row)
        self._app_tree.blockSignals(False)

    def _filter_apps(self) -> None:
        text = self._app_filter.text().strip().casefold() if hasattr(self, "_app_filter") else ""
        only_unknown = self._only_unknown.isChecked() if hasattr(self, "_only_unknown") else False
        for index in range(self._app_tree.topLevelItemCount()):
            item = self._app_tree.topLevelItem(index)
            exe = str(item.data(0, Qt.ItemDataRole.UserRole) or "")
            known = any(group.exe == exe and group.spec is not None for group in self._groups)
            hide = bool(text and text not in f"{item.text(1)} {exe}".casefold())
            hide = hide or (only_unknown and known)
            item.setHidden(hide)

    def _protect_selected(self) -> None:
        patterns = list(game_config.load_protected(self._config()))
        for item in self._app_tree.selectedItems():
            exe = str(item.data(0, Qt.ItemDataRole.UserRole) or "").strip()
            if exe and exe.casefold() not in {p.casefold() for p in patterns}:
                patterns.append(exe)
        if not patterns:
            return
        game_config.save_protected(self._config(), patterns)
        self._config().save()
        self._choices.protected = set(patterns)
        self._save_choices()
        self._append(f"{session.INFO}\tProtected {len(patterns)} pattern(s) from closing.")

    def _apply_preset(self, level: str) -> None:
        self._choices = session.preset(level, self._groups)
        self._apply_settings_to_choices()
        self._sync_flag_boxes()
        self._save_choices()
        self._refill_ticks()

    def _sync_flag_boxes(self) -> None:
        for attr, cb in self._flag_boxes.items():
            cb.setToolTip(help_info.FLAGS[attr])
            cb.blockSignals(True)
            cb.setChecked(getattr(self._choices, attr))
            cb.blockSignals(False)

    def _refill_ticks(self) -> None:
        for tree, bucket in ((self._svc_tree, self._choices.services),
                             (self._app_tree, self._choices.close)):
            tree.blockSignals(True)
            for i in range(tree.topLevelItemCount()):
                item = tree.topLevelItem(i)
                key = item.data(0, Qt.ItemDataRole.UserRole)
                item.setCheckState(0, Qt.CheckState.Checked if key in bucket else Qt.CheckState.Unchecked)
            tree.blockSignals(False)
        self._fill_apps(self._groups)
        self._update_estimate()

    def _update_estimate(self) -> None:
        if not widget_is_valid(self._estimate) or not getattr(self, "_procs", None):
            return
        total = session.total_handles(self._procs)
        freed = session.freed_estimate(self._procs, self._groups, self._choices.close)
        name = {catalog.REC: "Recommended", catalog.MAX: "Maximum"}.get(self._choices.preset, "Custom")
        self._estimate.setText(f"{name}: programs ticked to close hold ~{freed:,} handles (web-view "
                               f"helpers included) -> about {total - freed:,} of {total:,} left")

    def _app_plan(self, g: session.AppGroup, ticked: bool) -> str:
        if ticked:
            reopen = g.spec.reopen if g.spec else True
            if not reopen:
                return "closed (Windows starts it again when needed)"
            return "closed, reopened after" + (" with its tabs" if g.spec and g.spec.reopen_args else "")
        if g.spec and g.spec.lower and self._choices.lower:
            return "left open, Below Normal priority"
        if g.spec and not g.spec.close:
            return g.spec.why
        return "left open (tick it to close it while you play)"

    # ---- choices ------------------------------------------------------------------------------
    def _flag(self, attr: str, on: bool) -> None:
        setattr(self._choices, attr, on)
        self._choices.preset = "custom"
        self._save_choices()
        self._update_estimate()
        if attr == "lower":
            self._fill_apps(self._groups)

    def _svc_toggled(self, item: QTreeWidgetItem, column: int) -> None:
        if column == 0:
            self._toggle(self._choices.services, item.data(0, Qt.ItemDataRole.UserRole),
                         item.checkState(0) == Qt.CheckState.Checked)

    def _app_toggled(self, item: QTreeWidgetItem, column: int) -> None:
        if column != 0:
            return
        self._toggle(self._choices.close, item.data(0, Qt.ItemDataRole.UserRole),
                     item.checkState(0) == Qt.CheckState.Checked)
        group = next((g for g in self._groups if g.exe == item.data(0, Qt.ItemDataRole.UserRole)), None)
        if group is not None:
            self._app_tree.blockSignals(True)
            item.setText(3, self._app_plan(group, group.exe in self._choices.close))
            self._app_tree.blockSignals(False)
        self._update_estimate()

    def _toggle(self, bucket: set, key: str, on: bool) -> None:
        (bucket.add if on else bucket.discard)(key)
        self._choices.preset = "custom"
        self._save_choices()

    # ---- state --------------------------------------------------------------------------------
    def _show_state(self, handles: Optional[int] = None, processes: Optional[int] = None) -> None:
        if not widget_is_valid(self._state):
            return
        on = self._journal.active
        if on:
            self._state.setText(f"Game Mode is {session.age_text(self._journal)} "
                                f"({sum(1 for a in self._journal.actions if isinstance(a, dict) and a.get('done'))} changes)")
            age = session.session_age(self._journal)
            if self._recovery_message:
                self._show_error(self._recovery_message)
            elif age is not None and age > session.LONG_SESSION_S:
                self._show_error(session.long_session_warning(self._journal))
        else:
            self._state.setText("Game Mode is OFF")
        set_role(self._state, "statusSuccess" if on else "sectionTitle")
        self._numbers.setText(self._numbers_text(handles, processes))
        optimise_busy = self._optimise_tab is not None and self._optimise_tab.busy
        self._on_btn.setEnabled(not on and not self._busy and not optimise_busy)
        self._off_btn.setEnabled(on and not self._busy)
        if on:
            set_role(self._on_btn, "")
            set_role(self._off_btn, "accentButton")
        else:
            set_role(self._on_btn, "accentButton")
            set_role(self._off_btn, "")
        if hasattr(self, "_force_off_btn") and widget_is_valid(self._force_off_btn):
            self._force_off_btn.setEnabled(on)
            self._force_off_btn.setVisible(on)
        for widget in (*self._flag_boxes.values(), self._svc_tree, self._app_tree,
                       self._rec_btn, self._max_btn):
            widget.setEnabled(not on and not self._busy)

        # Write state file for external diagnostics / logging
        try:
            state_data = {
                "active": bool(on),
                "busy": bool(self._busy),
                "state_text": self._state.text() if widget_is_valid(self._state) else "",
                "numbers_text": self._numbers.text() if widget_is_valid(self._numbers) else "",
                "on_enabled": bool(self._on_btn.isEnabled()) if widget_is_valid(self._on_btn) else False,
                "off_enabled": bool(self._off_btn.isEnabled()) if widget_is_valid(self._off_btn) else False,
                "force_off_enabled": bool(getattr(self, "_force_off_btn", None) and self._force_off_btn.isEnabled()),
                "recovery_message": getattr(self, "_recovery_message", ""),
                "changes_count": sum(1 for a in self._journal.actions if isinstance(a, dict) and a.get("done")),
                "updated_at": datetime.datetime.now().isoformat()
            }
            state_path = os.path.join(self._journal.folder, "game_mode_state.json")
            os.makedirs(self._journal.folder, exist_ok=True)
            with open(state_path, "w", encoding="utf-8") as f:
                json.dump(state_data, f, indent=2)
        except Exception as exc:
            logger.debug("Could not write game_mode_state.json: %s", exc)

    def _numbers_text(self, handles: Optional[int], processes: Optional[int]) -> str:
        d = self._journal.data
        if self._journal.active and d.get("handles_before") is not None and handles is not None:
            freed = d["handles_before"] - handles
            return (f"Handles now {handles:,} in {processes} processes  ·  before Game Mode "
                    f"{d['handles_before']:,} in {d.get('processes_before')} ({freed:,} fewer)")
        if self._journal.active and d.get("handles_after") is not None:
            freed = d.get("handles_before", 0) - d["handles_after"]
            return (f"Handles {d['handles_before']:,} -> {d['handles_after']:,} ({freed:,} freed)  ·  "
                    f"processes {d.get('processes_before')} -> {d.get('processes_after')}")
        if handles is not None:
            return f"Now: {handles:,} handles in {processes} processes"
        return ""

    def _show_error(self, text: str) -> None:
        if widget_is_valid(self._banner):
            self._banner.set_error(text)

    def _append(self, payload: str) -> None:
        level, _, text = payload.partition("\t")
        mark = {session.OK: "[OK]  ", session.INFO: "[INFO]", session.WARN: "[WARN]",
                session.BAD: "[BAD] "}.get(level, "      ")
        now_dt = datetime.datetime.now()
        line = f"{now_dt:%H:%M:%S} {mark} {text}"
        full_line = f"{now_dt:%Y-%m-%d %H:%M:%S} {mark} {text}"
        if not widget_is_valid(self._log):
            self._pending_log = (self._pending_log + [line])[-500:]
        else:
            self._log.appendPlainText(line)

        # Persistent file logging
        try:
            log_path = os.path.join(self._journal.folder, "game_mode.log")
            os.makedirs(self._journal.folder, exist_ok=True)
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(full_line + "\n")
        except Exception as exc:
            logger.debug("Could not append to game_mode.log: %s", exc)

        # Python logger
        if level == session.BAD:
            logger.error("game mode: %s", text)
        elif level == session.WARN:
            logger.warning("game mode: %s", text)
        else:
            logger.info("game mode: %s", text)

    # ---- ON / OFF -----------------------------------------------------------------------------
    def _confirm_on(self, items) -> bool:
        from PyQt6.QtWidgets import QDialog
        from .confirm_dialog import PreflightDialog
        self._preflight_dialog = PreflightDialog(self._widget, items)
        try:
            return self._preflight_dialog.exec() == QDialog.DialogCode.Accepted
        finally:
            self._preflight_dialog = None

    def _cancel_preflight(self) -> None:
        if self._preflight_worker is not None:
            retire([self._preflight_worker])  # keeps it alive until its own finished
            self._preflight_worker = None
            self._busy = False
            self._show_state()
        if widget_is_valid(self._preflight_dialog):
            self._preflight_dialog.reject()

    def _turn_on(self) -> None:
        logger.info("game mode: _turn_on triggered (busy=%s, active=%s)", self._busy, self._journal.active)
        if (self._busy or self._journal.active
                or (self._optimise_tab is not None and self._optimise_tab.busy)):
            logger.warning("game mode: _turn_on aborted because busy or already active")
            return
        reasons = []
        try:
            from core.pending_reboot import check as pending_check
            state = pending_check()
            if state.needed:
                reasons.extend(preflight_guard.conflicts(
                    pending_reboot=True, reboot_reasons=state.reasons))
        except Exception:
            logger.warning("game mode: pending reboot unreadable", exc_info=True)
        try:
            from core.operation_lock import active_owner
            owner = active_owner()
            if owner:
                reasons.extend(preflight_guard.conflicts(owner=owner))
        except Exception:
            logger.warning("game mode: operation owner unreadable", exc_info=True)
        try:
            names = {getattr(proc, "name", "").casefold()
                     for proc in self._system.processes()}
            if names & {"tiworker.exe", "trustedinstaller.exe", "mousocoreworker.exe"}:
                reasons.extend(preflight_guard.conflicts(wu_installing=True))
        except Exception:
            logger.warning("game mode: servicing process state unreadable", exc_info=True)
        if self._settings.ac_guard:
            try:
                import psutil
                battery = psutil.sensors_battery()
                if (battery is not None and battery.power_plugged is False
                        and self._choices.preset == catalog.MAX):
                    reasons.append("This PC is on battery; Maximum is more likely to "
                                   "drain it and change the power plan.")
            except Exception:
                logger.debug("game mode: battery state unreadable", exc_info=True)
        if reasons:
            from PyQt6.QtWidgets import QMessageBox
            answer = QMessageBox.warning(
                self._widget, "Game Mode conflicts",
                "\n".join(f"* {reason}" for reason in reasons)
                + "\n\nContinue anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No)
            if answer != QMessageBox.StandardButton.Yes:
                return
        config = self._config()
        if config is not None:
            config.set("modules.game_mode.last_choices", self._choices.to_config())
            config.save()
        self._busy = True
        self._auto_started = False
        self._saw_game = False
        self._last_game_seen = None
        self._show_state()
        choices = session.choices_from_config(self._choices.to_config())
        own, sid, system = os.getpid(), _session_id(), self._system
        worker = Worker(lambda w: session.preflight(system, choices, own_pid=own, session_id=sid))
        self._preflight_worker = worker
        worker.signals.result.connect(lambda items: self._preflight_ready(worker, items, choices, own, sid))
        worker.signals.error.connect(lambda error: self._preflight_failed(worker, error))
        self._start(worker)

    def _preflight_failed(self, worker, error) -> None:
        if worker is not self._preflight_worker:
            return
        self._preflight_worker = None
        self._busy = False
        if widget_is_valid(self._widget):
            self._show_state()
            self._show_error(f"Game Mode preflight could not complete: {error}")

    def _preflight_ready(self, worker, items, choices, own, sid) -> None:
        if worker is not self._preflight_worker:
            return
        self._preflight_worker = None
        if not widget_is_valid(self._widget):
            self._busy = False
            return
        if not self._confirm_on(items):
            self._busy = False
            self._show_state()
            return
        if not widget_is_valid(self._widget) or self._journal.active:
            self._busy = False
            self._show_state()
            return
        self._log.clear()
        self._tabs.setCurrentIndex(2)
        system, journal = self._system, self._journal

        def work(w):
            def log(level, text):
                w.signals.log_line.emit(f"{level}\t{text}")
            if self._settings.restore_point:
                from core.system_restore import create_restore_point
                log(session.INFO, "Creating a System Restore point before Game Mode ON...")
                ok, _out = create_restore_point("Windows Client Tool - before Game Mode")
                if not ok:
                    raise RuntimeError(
                        "Nothing was applied: the System Restore point could not be "
                        "created (System Restore off or blocked by policy?). Turn off "
                        "'Create a restore point before ON' in the Session tab to continue.")
                log(session.INFO, "Restore point created.")
            return session.turn_on(system, choices, journal, log, own, sid,
                                   getattr(self, "_tracker", None))
        self._run(work, self._on_done)

    def _cancel_all_operations(self) -> None:
        """Cancel and reset all running Game Mode workers and timers."""
        if self._enforce_timer is not None:
            self._enforce_timer.stop()
        if self._monitor_timer is not None:
            self._monitor_timer.stop()
        if self._preflight_worker is not None:
            try:
                retire([self._preflight_worker])  # keeps it alive until its own finished
            except Exception as exc:
                logger.debug("Could not cancel preflight worker: %s", exc)
            self._preflight_worker = None
        if self._enforce_worker is not None:
            try:
                retire([self._enforce_worker])  # keeps it alive until its own finished
            except Exception as exc:
                logger.debug("Could not cancel enforce worker: %s", exc)
            self._enforce_worker = None
        if hasattr(self, "_wave_metrics_tab") and self._wave_metrics_tab is not None:
            if hasattr(self._wave_metrics_tab, "cancel"):
                try:
                    self._wave_metrics_tab.cancel()
                except Exception as exc:
                    logger.debug("Could not cancel wave metrics tab: %s", exc)
        for w in list(self._workers):
            try:
                w.cancel()
            except Exception as exc:
                logger.debug("Could not cancel worker %s: %s", w, exc)
        self._workers.clear()
        self._off_pending = False

    def _turn_off(self, force: bool = False) -> None:
        logger.info("game mode: _turn_off triggered (force=%s, active=%s, busy=%s, enforce_worker=%s)",
                    force, self._journal.active, self._busy, self._enforce_worker is not None)
        if not self._journal.active and not force:
            logger.warning("game mode: _turn_off aborted because journal is not active")
            return
        if self._busy and not force:
            logger.warning("game mode: _turn_off aborted because game mode is busy")
            return
        self._busy = True
        self._show_state()
        self._tabs.setCurrentIndex(2)
        if self._enforce_timer is not None:
            self._enforce_timer.stop()
        if self._monitor_timer is not None:
            self._monitor_timer.stop()
        if hasattr(self, "_wave_metrics_tab") and self._wave_metrics_tab is not None:
            if hasattr(self._wave_metrics_tab, "cancel"):
                self._wave_metrics_tab.cancel()
        if self._enforce_worker is not None and not force:
            self._off_pending = True
            if hasattr(self._enforce_worker, "cancel"):
                self._enforce_worker.cancel()
            return
        if force:
            self._cancel_all_operations()
            self._busy = True
        self._start_off(force=force)

    def _start_off(self, force: bool = False) -> None:
        system, journal = self._system, self._journal

        def work(w):
            log = lambda level, text: w.signals.log_line.emit(f"{level}\t{text}")  # noqa: E731
            return session.turn_off(system, journal, log, 10.0,
                                    getattr(self, "_tracker", None), force=force)
        self._run(work, self._off_done, track_resource=False)

    def _run(self, work, done, track_resource: bool = True) -> None:
        w = Worker(work)
        w.signals.log_line.connect(self._append)
        w.signals.result.connect(done)
        w.signals.error.connect(self._failed)
        w.signals.cancelled.connect(lambda: self._on_worker_cancelled(done))
        self._start(w, track_resource=track_resource)

    def _on_worker_cancelled(self, done_callback=None) -> None:
        self._busy = False
        self._off_pending = False
        self._show_state()
        if done_callback is self._off_done:
            self._off_done([])
        else:
            self._show_error("Game Mode operation was cancelled.")

    def _on_done(self, data: dict) -> None:
        self._busy = False
        if self._history_tab is not None:
            self._history_tab.invalidate()
        self._start_enforcing()
        self._append(f"{session.OK}\tGame Mode is ON. Handles {data.get('handles_before', 0):,} -> "
                     f"{data.get('handles_after', 0):,}, processes {data.get('processes_before')} -> "
                     f"{data.get('processes_after')}. Leave this app open to keep it tight.")
        self._show_state()
        target = self._settings.handle_target
        after = data.get("handles_after")
        if target and isinstance(after, int) and after > target:
            note = f"Handles are {after:,}, above the {target:,} session target."
            self._append(f"{session.WARN}\t{note}")
            self._notify("Game Mode", note, "warning")
        self._notify("Game Mode", "Game Mode is ON.")
        if self._session_tab is not None:
            self._session_tab.refresh()

    def _off_done(self, report: List[dict]) -> None:
        self._busy = False
        self._saw_game = False
        self._last_game_seen = None
        if self._history_tab is not None:
            self._history_tab.invalidate()
        if self._enforce_timer is not None:
            self._enforce_timer.stop()
        if hasattr(self, "_wave_metrics_tab") and self._wave_metrics_tab is not None:
            if hasattr(self._wave_metrics_tab, "cancel"):
                self._wave_metrics_tab.cancel()
        _keep_awake(False)
        bad = sum(1 for r in report if r.get("level") == session.BAD)
        if self._journal.active:
            message = next((r.get("text", "") for r in reversed(report)
                            if "Recovery incomplete:" in r.get("text", "")),
                           "Recovery incomplete: journal kept. Game Mode stays ON; OFF can be tried again.")
            self._recovery_message = message
            self._append(f"{session.BAD}\t{message}")
            self._show_state()
            self._show_error(message)
        else:
            self._recovery_message = ""
            self._append(f"{session.BAD if bad else session.OK}\tGame Mode is OFF -- "
                         + ("rejected journal entries; see the Log tab." if bad
                            else "everything is back as it was."))
            self._show_state()
            if bad:
                self._show_error("Game Mode OFF: rejected journal entries -- see the Log tab.")
            elif widget_is_valid(self._banner):
                self._banner.hide()
        self._refresh_all()
        if self._journal.active:
            self._notify("Game Mode", self._recovery_message, "error")
        else:
            self._notify("Game Mode", "Game Mode is OFF.", "info")
        if self._session_tab is not None:
            self._session_tab.refresh()

    def _failed(self, err) -> None:
        self._busy = False
        if self._history_tab is not None:
            self._history_tab.invalidate()
        self._show_error(f"Game Mode stopped with an error: {err}. Whatever was changed is in the "
                         "journal -- Game Mode OFF puts it back.")
        self._journal.load()
        self._show_state()

    def _start_enforcing(self) -> None:
        _keep_awake(True)
        if self._enforce_timer is None:
            self._enforce_timer = QTimer()
            self._enforce_timer.timeout.connect(self._enforce)
        self._enforce_timer.start(ENFORCE_MS)

    def _enforce(self) -> None:
        if self._busy or self._enforce_worker is not None:
            return
        if not self._journal.active:
            self._maybe_auto_on()
            return
        if self._pause.paused():
            return
        system, journal = self._system, self._journal
        bound = self._settings.bound_game
        alive = None
        if bound:
            try:
                alive = game_library.running_game(bound, system.processes())
            except Exception:
                logger.warning("_enforce: falling back after an error", exc_info=True)
                alive = None
            if alive:
                self._saw_game = True
                self._last_game_seen = time.time()
        should_off, reason = session_control.should_auto_off(
            started=journal.data.get("started"), now=time.time(),
            minutes=self._settings.auto_off_minutes,
            game_alive=alive if self._saw_game else True,
            last_alive=self._last_game_seen,
            grace_s=self._settings.auto_off_grace_s)
        if should_off:
            self._append(f"{session.INFO}\tAuto-OFF: {reason}.")
            self._notify("Game Mode", f"Turning Game Mode OFF: {reason}.")
            self._turn_off()
            return

        def work(w):
            return session.enforce(system, journal,
                                   lambda level, text: w.signals.log_line.emit(f"{level}\t{text}"),
                                   cancel_check=lambda: w.is_cancelled)
        w = Worker(work)
        w.signals.log_line.connect(self._append)
        w.signals.error.connect(lambda err: logger.warning("game mode: enforce failed: %s", err))
        self._enforce_worker = w
        w.signals.finished.connect(self._enforce_finished)
        self._start(w)

    def _monitor_tick(self) -> None:
        if self._busy:
            return
        if not self._journal.active:
            self._maybe_auto_on()
            return
        schedule = session_control.schedule_for(
            datetime.datetime.now(), game_config.load_schedules(self._config()))
        if not schedule and self._schedule_active:
            self._schedule_active = False
            if self._auto_started:
                self._auto_started = False
                self._turn_off()

    def _maybe_auto_on(self) -> None:
        if self._busy or self._journal.active:
            return
        config = self._config()
        schedule = session_control.schedule_for(datetime.datetime.now(),
                                                game_config.load_schedules(config))
        if schedule and not self._schedule_active:
            self._schedule_active = True
            self._auto_on(schedule.get("profile", ""))
            return
        if not schedule and self._schedule_active:
            self._schedule_active = False
            if self._auto_started and self._journal.active:
                self._auto_started = False
                self._turn_off()
            return
        if self._settings.auto_on_armed:
            bindings = game_config.load_bindings(self._config())
            candidates = list(bindings.keys())
            if self._settings.bound_game and self._settings.bound_game not in bindings:
                candidates.insert(0, self._settings.bound_game)
            if not candidates:
                return
            try:
                procs = self._system.processes()
            except Exception:
                logger.warning("_maybe_auto_on: falling back after an error", exc_info=True)
                return
            matched_game = ""
            for game_path in candidates:
                if game_library.running_game(game_path, procs):
                    matched_game = game_path
                    break
            if matched_game and not self._auto_started:
                self._auto_started = True
                self._auto_on(profile=bindings.get(matched_game, ""))
            elif not matched_game:
                self._auto_started = False

    def _enforce_finished(self) -> None:
        self._enforce_worker = None
        if self._off_pending:
            self._off_pending = False
            self._start_off()

    def _start(self, w: Worker, track_resource: bool = True) -> None:
        """Track `w` until it finishes -- the enforce tick runs every minute
        for as long as Game Mode is on, so finished workers must not pile up."""
        self._workers.append(w)
        if track_resource and hasattr(self, "_tracker") and self._tracker is not None:
            self._tracker.track_worker(w)

        def _on_finished():
            if w in self._workers:
                self._workers.remove(w)
            if hasattr(self, "_tracker") and self._tracker is not None:
                if hasattr(self._tracker, "untrack_worker"):
                    self._tracker.untrack_worker(w)

        w.signals.finished.connect(_on_finished)
        pool = getattr(self, "_pool", None) or getattr(getattr(self, "app", None), "thread_pool", None)
        if pool is not None:
            pool.start(w)
        else:
            w.run()
