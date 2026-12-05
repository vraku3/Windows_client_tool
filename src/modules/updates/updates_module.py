# Many names below are imported but used only by the tab files; they stay
# importable from here because tests and older callers reach them as
# `updates_module.<name>`. Patch them where they are USED (the tab file).
import os
import html
import re
import subprocess
import sys
from dataclasses import replace
from typing import List, Optional

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel, QTabWidget,
    QTableWidget, QHeaderView, QPlainTextEdit,
    QTableWidgetItem,
    QCheckBox, QTimeEdit, QComboBox, QProgressBar, QLineEdit, QMessageBox,
    QGroupBox, QScrollArea, QSpinBox, QSplitter, QMenu, QApplication,
)
from PyQt6.QtCore import Qt, QThreadPool, QTime, QElapsedTimer, QUrl, QTimer
from PyQt6.QtGui import QFont, QColor, QDesktopServices

from ui.app_facts import bind_row

from core.admin_utils import is_admin
from core.app_facts import AppFactsIndex
from core.base_module import BaseModule
from ui.empty_state import EmptyState
from ui.table_style import apply_table_style
from .overview import UpdatesOverview
from .activity_ledger import record_winget_activity, record_wu_activity
from .activity_widget import ActivityWidget
from . import reboot_reconcile, run_checkpoint, scan_history, wu_categories
from core.system_paths import cmd_exe
from core.module_groups import ModuleGroup
from core.worker import Worker, COMWorker, retire
from modules.updates.operation_guard import maintenance_worker
from core.windows_utils import is_reboot_pending
from core.blocklist import add_pattern, add_exclusion, load_exclusions, is_blocked
from .exclusions_ui import ExclusionsEditor, ExcludedOffers
from core.events import (
    NOTIFY_BALLOON, NAV_REQUEST_MODULE, BalloonNotifyData, NavRequestData,
)
from core.table_ui import centered_item, center_header, set_role
from core.widget_life import widget_is_valid
from modules.updates.csv_io import save_csv as _save_csv
from modules.updates.export_csv import app_offers_to_csv, wu_offers_to_csv
from modules.updates.winget_updater import (
    fetch_updates, install_update, show_package_details, AppUpdate, UpdateOutcome,
)
from modules.updates.windows_updater import (
    fetch_pending_updates, install_updates_iter, download_updates_iter, hide_update,
    unhide_update, order_for_install,
    WindowsUpdate, InstallResult, DownloadResult, size_text, severity_text, reboot_text,
    HELD_TEXT, wu_status_text, split_scan, update_status_text,
)
from modules.updates.store_updates_tab import _StoreUpdatesTab
from modules.updates.run_all_tab import _RunAllTab
from modules.updates.scan_timestamps import record_scan, load_timestamps, elapsed_text, is_stale
from ui.error_banner import ErrorBanner
import logging
from core.semantic_colors import chrome, semantic
logger = logging.getLogger(__name__)


_widget_valid = widget_is_valid

from modules.updates.updates_common import (
    _version_key, _ScanStatusLabel, _ScanChanges, _start_scan, _maybe_toast,
    UNATTENDED_TASK_NAME, LEGACY_TASK_NAME,
)
# The tabs live in their own files (point 3, split huge files); they are
# re-exported here so `updates_module._AppUpdatesTab` keeps working.
from modules.updates.app_updates_tab import _AppUpdatesTab  # noqa: F401
from modules.updates.win_updates_tab import _WinUpdatesTab  # noqa: F401
from modules.updates.update_settings_tab import _UpdateSettingsTab  # noqa: F401

# ---------------------------------------------------------------------------
# UpdatesModule — BaseModule entry point
# ---------------------------------------------------------------------------

class UpdatesModule(BaseModule):
    name = "Updates"
    icon = "🔄"
    description = "Windows Update, winget, and Microsoft Store update management"
    requires_admin = True
    group = ModuleGroup.TOOLS

    def __init__(self):
        super().__init__()
        self._app_tab: Optional[_AppUpdatesTab] = None
        self._win_tab: Optional[_WinUpdatesTab] = None
        self._store_tab: Optional[_StoreUpdatesTab] = None
        self._runall_tab: Optional[_RunAllTab] = None
        self._settings_tab: Optional[_UpdateSettingsTab] = None
        self._tabs: Optional[QTabWidget] = None
        self._runall_controller = None

    def _ensure_runall_controller(self):
        if self._runall_controller is None:
            from modules.updates.run_all_controller import RunAllController
            self._runall_controller = RunAllController(self.app)
            self._runall_controller.snapshot_changed.connect(self._on_runall_snapshot)
        elif self.app is not None:
            self._runall_controller.set_app(self.app)
        return self._runall_controller

    def _on_runall_snapshot(self, snap) -> None:
        if _widget_valid(self._tabs):
            self._tabs.setTabText(3, "Run All ●" if snap.is_active else "Run All")

    def create_widget(self) -> QWidget:
        root = QWidget()
        layout = QVBoxLayout(root)
        self._overview = UpdatesOverview()
        layout.addWidget(self._overview)
        self._reconcile_lbl = QLabel()
        self._reconcile_lbl.setWordWrap(True)
        self._reconcile_lbl.setVisible(False)
        layout.addWidget(self._reconcile_lbl)
        self._busy_lbl = QLabel()
        self._busy_lbl.setWordWrap(True)
        self._busy_lbl.setVisible(False)
        layout.addWidget(self._busy_lbl)
        self._tabs = QTabWidget()
        layout.addWidget(self._tabs, 1)

        self._app_tab = _AppUpdatesTab()
        self._app_tab.set_app(self.app)
        self._app_tab.set_updates_listener(self._on_app_updates)

        self._win_tab = _WinUpdatesTab()
        self._win_tab.set_app(self.app)
        self._app_tab._overview = self._overview
        self._win_tab._overview = self._overview

        self._store_tab = _StoreUpdatesTab()
        self._store_tab.set_app(self.app)
        self._store_tab.set_finish_callback(self._refresh_apps)
        self._store_scan_status = _ScanStatusLabel("store", self._store_tab)
        self._store_scan_status.set_app(self.app)
        self._store_tab.layout().addWidget(self._store_scan_status)

        controller = self._ensure_runall_controller()
        self._runall_tab = _RunAllTab(controller=controller)
        self._runall_tab.set_app(self.app)

        self._settings_tab = _UpdateSettingsTab()
        self._settings_tab.set_app(self.app)
        self._settings_tab._exclusions_editor.changed.connect(self._app_tab.refresh_exclusions)
        self._settings_tab._exclusions_editor.changed.connect(self._win_tab._do_refresh)
        self._settings_tab._stale_hours.valueChanged.connect(lambda _: self._refresh_scan_status())

        self._tabs.addTab(self._app_tab, "App Updates")
        self._tabs.addTab(self._win_tab, "Windows Updates")
        self._tabs.addTab(self._store_tab, "Microsoft Store")
        self._tabs.addTab(self._runall_tab, "Run All")
        self._tabs.addTab(self._settings_tab, "Settings")
        self._tabs.currentChanged.connect(self._on_tab_changed)
        for key, index in (("apps", 0), ("windows", 1), ("held", 1), ("restart", 1), ("patch", 1), ("last", 4), ("task", 4)):
            self._overview.tiles_by_key[key].clicked.connect(lambda i=index: self._tabs.setCurrentIndex(i))
        from modules.cleanup.help_ui import explain_panes
        from .help_text import CONTROLS, HEADERS, FIELDS, PANES
        explain_panes(self._tabs, CONTROLS, HEADERS, FIELDS, PANES)
        return root

    def _refresh_overview_health(self):
        if getattr(self, "_health_worker", None) is not None or not hasattr(self, "_overview"):
            return
        worker = COMWorker(self._read_overview_health)
        self._health_worker = worker

        def received(result):
            if _widget_valid(self._overview) and self._health_worker is worker:
                health, restart, reason, os_build, patch_st, patch_err = result
                self._overview.set_health(health, restart, reason)
                self._overview.set_patch_status(os_build, patch_st, patch_err)

        def failed(message):
            logger.warning("Update overview health read failed: %s", message)
            if _widget_valid(self._overview) and self._health_worker is worker:
                for key in ("task", "last", "restart", "patch"):
                    self._overview.tiles_by_key[key].set_unreadable(str(message))

        def finished():
            if self._health_worker is worker:
                self._health_worker = None

        worker.signals.result.connect(received)
        worker.signals.error.connect(failed)
        worker.signals.finished.connect(finished)
        self._workers.append(worker)
        worker.signals.finished.connect(lambda: self._workers.remove(worker) if worker in self._workers else None)
        pool = getattr(self.app, "thread_pool", None) or self.thread_pool
        pool.start(worker)

    @staticmethod
    def _read_overview_health(worker):
        from .task_health import check_task_health
        from .patch_status import read_os_build, read_patch_status
        health = check_task_health(UNATTENDED_TASK_NAME)
        reason = ""
        try:
            from core.pending_reboot import check
            pending = check()
            restart = pending.needed if pending.needed or not pending.unreadable else None
            reason = "; ".join(pending.unreadable)
        except Exception as exc:
            logger.warning("Could not read pending restart: %s", exc)
            restart, reason = None, str(exc)
        os_build = read_os_build()
        patch_st, patch_err = read_patch_status()
        return health, restart, reason, os_build, patch_st, patch_err

    def _refresh_apps(self) -> None:
        """Re-scan the shared winget source (also refreshes the Store view)."""
        self._app_tab._do_refresh()

    def _on_app_updates(self, updates: List[AppUpdate]) -> None:
        if _widget_valid(self._tabs):
            n_apps = len(getattr(self._app_tab, "_updates", None) or [])
            self._tabs.setTabText(0, f"App Updates ({n_apps})" if n_apps else "App Updates")
        if widget_is_valid(self._store_tab):
            self._store_tab.set_updates(updates)
            n_store = len(self._store_tab._updates)
            self._store_scan_status.record(n_store)
            if _widget_valid(self._tabs):
                self._tabs.setTabText(2, f"Microsoft Store ({n_store})" if n_store else "Microsoft Store")

    def _refresh_scan_status(self):
        for tab in (self._app_tab, self._win_tab):
            if widget_is_valid(tab):
                tab._scan_status.refresh()
        label = getattr(self, "_store_scan_status", None)
        if widget_is_valid(label):
            label.refresh()

    def on_activate(self) -> None:
        if _widget_valid(self._runall_tab):
            self._runall_tab.set_module_active(True)
            self._runall_tab.sync_from_controller()
        self._refresh_overview_health()
        self._reconcile_after_restart()
        self._start_busy_poll()
        self._on_tab_changed(self._tabs.currentIndex() if self._tabs else 0)

    def receive_navigation(self, payload: Optional[dict]) -> None:
        if not payload or not _widget_valid(self._tabs):
            return
        tab_key = str(payload.get("tab") or "").strip().casefold()
        tab_map = {"apps": 0, "wu": 1, "windows": 1, "store": 2, "run_all": 3, "runall": 3, "settings": 4}
        if tab_key in tab_map:
            self._tabs.setCurrentIndex(tab_map[tab_key])
            if tab_key in ("run_all", "runall") and _widget_valid(self._runall_tab):
                self._runall_tab.sync_from_controller()

    def has_active_operation(self) -> Optional[str]:
        ctrl = self._runall_controller
        if ctrl is not None and ctrl.is_active:
            snap = ctrl.snapshot
            stage = snap.current_stage_label or snap.current_stage or "maintenance"
            return f"Updates Run All ({stage})"
        if getattr(self._app_tab, "_installing", False):
            return "App Updates install"
        if getattr(self._win_tab, "_installing", False):
            return "Windows Update install"
        if getattr(self._store_tab, "_updating", False):
            return "Microsoft Store update"
        return None

    def get_status_info(self) -> str:
        ctrl = self._runall_controller
        if ctrl is not None and ctrl.is_active:
            snap = ctrl.snapshot
            mins, secs = divmod(int(snap.elapsed_s), 60)
            return f"Run All ({snap.stage_index}/{snap.total_stages}): {snap.current_stage_label or snap.phase} · {mins}m {secs:02d}s"
        return ""

    def _start_busy_poll(self) -> None:
        if getattr(self, "_busy_timer", None) is None:
            self._busy_timer = QTimer(self._busy_lbl)
            self._busy_timer.setInterval(1500)
            self._busy_timer.timeout.connect(self._refresh_busy)
        self._refresh_busy()
        self._busy_timer.start()

    def _refresh_busy(self) -> None:
        """Show and gate on the machine-wide operation owner (#17)."""
        if not _widget_valid(self._busy_lbl):
            return
        try:
            from core.operation_lock import active_owner
            owner = active_owner()
        except Exception:
            logger.warning("Could not read the operation coordinator state", exc_info=True)
            owner = None
        if owner:
            self._busy_lbl.setText(
                f"Operation in progress: {owner}. Installing is disabled until it finishes.")
            set_role(self._busy_lbl, "statusWarning")
        self._busy_lbl.setVisible(bool(owner))
        for tab in (self._app_tab, self._win_tab, self._store_tab, self._runall_tab):
            setter = getattr(tab, "set_maintenance_busy", None)
            if setter is not None:
                try:
                    setter(owner or "")
                except Exception:
                    logger.warning("Could not update a tab's busy state", exc_info=True)

    def _reconcile_after_restart(self) -> None:
        """Verify updates that asked for a restart, once per session."""
        if getattr(self, "_reconciled_once", False) or getattr(self, "_reconcile_worker", None):
            return
        self._reconciled_once = True
        folder = getattr(self.app, "app_data_dir", None)
        pending = reboot_reconcile.load(folder)
        unfinished_run = run_checkpoint.unfinished(folder)
        if not pending and not unfinished_run:
            return

        def _run(_worker):
            reconciled_run = None
            if unfinished_run:
                try:
                    reconciled_run = run_checkpoint.reconcile_checkpoint(folder)
                except Exception:
                    logger.warning("Checkpoint post-reboot reconcile failed", exc_info=True)

            results = []
            if pending:
                offers = None
                if any(str(row.get("source") or "winget").casefold() != "wu" for row in pending):
                    try:
                        from modules.updates.winget_updater import fetch_updates
                        offers = fetch_updates()
                    except Exception:
                        logger.warning("Post-restart scan failed", exc_info=True)
                reboot = None
                try:
                    from core.pending_reboot import check
                    state = check()
                    if not (state.unreadable and not state.reasons):
                        reboot = bool(state.reasons)
                except Exception:
                    logger.warning("Could not read the restart state after a reboot", exc_info=True)
                results = reboot_reconcile.reconcile(pending, offers, reboot)
            return (results, reconciled_run)

        def _received(res_tuple):
            results, reconciled_run = res_tuple
            if _widget_valid(self._runall_tab):
                try:
                    self._runall_tab.refresh_checkpoint_note()
                except Exception as exc:
                    logger.debug("Failed refreshing checkpoint note: %s", exc)
            if reconciled_run:
                from core.timeline import record
                record(folder, "updates", "checkpoint_reconciled",
                       f"Maintenance checkpoint reconciled after restart: {reconciled_run.get('status')}")

            if not results or not _widget_valid(self._reconcile_lbl):
                return
            from .activity_ledger import record_activity
            from core.timeline import record
            for row in results:
                try:
                    record_activity(folder, {
                        "source": row["source"], "id": row["id"], "name": row["name"],
                        "version_before": row.get("version_before"),
                        "version_offered": row.get("version_offered"),
                        "version_after": None, "outcome": row["status"],
                        "detail": row["detail"], "context": "post_reboot"})
                except (OSError, AttributeError):
                    logger.warning("Could not record a post-restart result", exc_info=True)
            reboot_reconcile.forget(folder, reboot_reconcile.resolved(results))
            confirmed = sum(1 for row in results if row["status"] == reboot_reconcile.CONFIRMED)
            pending_count = sum(1 for row in results if row["status"] == reboot_reconcile.STILL_PENDING)
            unverified = sum(1 for row in results if row["status"] in
                             (reboot_reconcile.UNVERIFIED, reboot_reconcile.UNKNOWN))
            parts = [f"{confirmed} confirmed"]
            if unverified:
                parts.append(f"{unverified} unverifiable")
            if pending_count:
                parts.append(f"{pending_count} still pending")
            self._reconcile_lbl.setText("After the restart: " + ", ".join(parts) + ".")
            self._reconcile_lbl.setToolTip("\n".join(f"{r['name']}: {r['detail']}" for r in results))
            set_role(self._reconcile_lbl, "statusWarning" if pending_count else "statusSuccess")
            self._reconcile_lbl.setVisible(True)
            record(folder, "updates", "post_reboot_reconcile",
                   f"Post-restart reconciliation: {confirmed} confirmed, {pending_count} still pending, {unverified} unverifiable",
                   {"confirmed": confirmed, "pending": pending_count, "unverified": unverified},
                   "warning" if pending_count or unverified else "info")

        def _failed(message):
            logger.warning("Post-restart reconciliation failed: %s", message)

        def _finished():
            self._reconcile_worker = None
            if worker in self._workers:
                self._workers.remove(worker)

        worker = Worker(_run)
        worker.signals.result.connect(_received)
        worker.signals.error.connect(_failed)
        worker.signals.finished.connect(_finished)
        self._reconcile_worker = worker
        self._workers.append(worker)
        pool = getattr(self.app, "thread_pool", None) or self.thread_pool
        pool.start(worker)

    def _on_tab_changed(self, index: int) -> None:
        self._refresh_scan_status()
        if self._runall_controller is not None and self._runall_controller.snapshot.state != "idle":
            self._runall_controller._publish_state(self._runall_controller.snapshot)
        runall_active = bool(self._runall_controller and self._runall_controller.is_active)
        if index == 0:
            if not runall_active:
                self._app_tab.auto_scan()
        elif index == 1:
            if not runall_active:
                self._win_tab.auto_scan()
        elif index == 2:
            # Store tab piggybacks on the shared winget scan — no separate call.
            if not runall_active:
                self._app_tab.auto_scan()
        elif index == 3:
            self._runall_tab.sync_from_controller()
            self._runall_tab._activity.refresh()
            self._runall_tab.refresh_checkpoint_note()
        elif index == 4:
            self._settings_tab._exclusions_editor.set_offers(self._current_offers())
            self._settings_tab._exclusions_editor.load(self.app)
            # Settings' task-health line is a live read, not a cache — refresh
            # it every time the tab becomes visible, not just at module build.
            self._settings_tab._refresh_task_health()

    def _current_offers(self):
        """Every offer the last scans saw, for exclusion previews."""
        rows = []
        for offer in getattr(self._app_tab, "_all_offers", None) or []:
            rows.append((offer.name, offer.winget_id))
        for offer in getattr(self._win_tab, "_updates", None) or []:
            rows.append((offer.title, offer.kb))
        return rows

    def on_deactivate(self) -> None:
        # Leaving the pane cancels nothing: a cancel used to reach winget as
        # `taskkill /T /F` in the middle of an install. Scans and installs run
        # on until they finish; Run All has Stop (before the next package), and
        # app exit (on_stop) stops the rest between packages.
        if _widget_valid(self._runall_tab):
            self._runall_tab.set_module_active(False)
        if getattr(self, "_busy_timer", None) is not None:
            self._busy_timer.stop()

    def on_start(self, app) -> None:
        self.app = app
        if self._runall_controller is not None:
            self._runall_controller.set_app(app)

    def on_stop(self) -> None:
        if getattr(self, "_busy_timer", None) is not None:
            self._busy_timer.stop()
        self.cancel_all_workers()
        if self._runall_controller is not None:
            self._runall_controller.shutdown()
        for tab in (self._app_tab, self._win_tab, self._store_tab, self._runall_tab, self._settings_tab):
            if tab is not None and hasattr(tab, "_cancel_all"):
                tab._cancel_all()
