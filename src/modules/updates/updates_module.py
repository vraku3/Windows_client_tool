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


def _version_key(value) -> tuple:
    """Numeric sort key for versions; unparseable versions sort as (0,)."""
    parts = re.findall(r"\d+", str(value or ""))
    return tuple(int(part) for part in parts) if parts else (0,)


UNATTENDED_TASK_NAME = "WinClientTool_UnattendedMaintenance"
LEGACY_TASK_NAME = "WinClientTool_UpdateCheck"


class _ScanStatusLabel(QLabel):
    def __init__(self, source, parent=None):
        super().__init__("Never scanned", parent)
        self.source = source
        self.app = None
        self._timer = QTimer(self)
        self._timer.setInterval(60_000)
        self._timer.timeout.connect(self.refresh)
        self._timer.start()

    def set_app(self, app):
        self.app = app
        self.refresh()

    def record(self, count):
        directory = getattr(self.app, "app_data_dir", None)
        if directory is None:
            return
        try:
            record_scan(directory, self.source, True, count)
        except OSError as exc:
            logger.warning("Could not save %s scan timestamp: %s", self.source, exc)
            self.setText("Scan completed; could not save last scan time")
            self.setToolTip(str(exc))
            set_role(self, "statusWarning")
            return
        self.refresh()

    def refresh(self):
        if not widget_is_valid(self):
            return
        directory = getattr(self.app, "app_data_dir", None)
        entry = load_timestamps(directory).get(self.source) if directory is not None else None
        set_role(self, "")
        self.setToolTip("")
        if not entry:
            self.setText("Never scanned")
            return
        threshold = self.app.config.get("updates.stale_hours", 4)
        stale = is_stale(entry["ts"], threshold)
        text = f"Last scan: {elapsed_text(entry['ts'])} ({entry['count']} updates found)"
        if stale:
            text += " -- results may be stale"
            set_role(self, "statusWarning")
        self.setText(text)
        self.setToolTip(f"Last successful scan: {entry['ts']}")


class _ScanChanges(QGroupBox):
    """Collapsible "what changed since the previous successful scan" panel."""

    def __init__(self, parent=None):
        super().__init__("Changes since last scan", parent)
        self.setCheckable(True)
        self.setChecked(False)
        layout = QVBoxLayout(self)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Update", "Change", "Detail"])
        self.table.horizontalHeader().setStretchLastSection(False)
        for col in range(3):
            self.table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
        self.table.setColumnWidth(0, 240)
        self.table.setColumnWidth(1, 100)
        self.table.setColumnWidth(2, 220)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setMaximumHeight(150)
        apply_table_style(self.table)
        layout.addWidget(self.table)
        self.table.hide()
        self.toggled.connect(self.table.setVisible)
        self.setVisible(False)

    def set_changes(self, result) -> None:
        rows = []
        for row in (result or {}).get("new", []):
            rows.append((row["name"], "New", f"offered {row.get('offered') or 'unknown'}"))
        for row in (result or {}).get("changed", []):
            rows.append((row["name"], "Changed", f"{row.get('was')} → {row.get('offered')}"))
        for row in (result or {}).get("gone", []):
            rows.append((row["name"], "No longer offered", row.get("offered") or ""))
        first = bool((result or {}).get("first"))
        if first or not rows:
            self.setVisible(False)
            self.table.setRowCount(0)
            return
        self.setTitle(f"Changes since last scan ({len(rows)})")
        self.setVisible(True)
        self.table.setRowCount(len(rows))
        for i, values in enumerate(rows):
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if values[1] == "New":
                    item.setForeground(QColor(semantic("success")))
                elif values[1] == "No longer offered":
                    item.setForeground(QColor(chrome("text_muted")))
                else:
                    item.setForeground(QColor(semantic("warning")))
                self.table.setItem(i, col, item)


def _start_scan(tab, worker, on_result=None):
    """Only the current read may update controls or the displayed offers."""
    tab._scan_worker = worker
    for name in ("_install_btn", "_update_sel_btn", "_update_all_btn", "_refresh_btn"):
        button = getattr(tab, name, None)
        if button is not None:
            button.setEnabled(False)
    tab._empty_state.action_button.setEnabled(False)

    def deliver(callback, value):
        if not _widget_valid(tab) or tab._scan_worker is not worker:
            return
        tab._scan_worker = None
        tab._empty_state.action_button.setEnabled(not getattr(tab, "_installing", False))
        tab._refresh_btn.setEnabled(not getattr(tab, "_installing", False))
        installing = getattr(tab, "_installing", False)
        callback(value)
        if installing:
            tab._installing = True
            tab._empty_state.action_button.setEnabled(False)
            for name in ("_install_btn", "_update_sel_btn", "_update_all_btn", "_refresh_btn"):
                button = getattr(tab, name, None)
                if button is not None:
                    button.setEnabled(False)

    worker.signals.result.connect(lambda result: deliver(on_result or tab._on_updates, result))
    worker.signals.error.connect(lambda error: deliver(tab._on_error, error))
    worker.signals.cancelled.connect(lambda: deliver(tab._on_error, "Scan cancelled; check again to retry."))
    worker.signals.finished.connect(lambda: tab._workers.remove(worker) if worker in tab._workers else None)
    tab._workers.append(worker)
    QThreadPool.globalInstance().start(worker)


def _maybe_toast(app, timer: Optional[QElapsedTimer], title: str, message: str) -> None:
    """Publish a tray balloon if the operation ran longer than 20s and the
    user hasn't disabled toasts."""
    if app is None or timer is None:
        return
    if timer.elapsed() <= 20_000:
        return
    if not app.config.get("app.toast_on_long_ops", True):
        return
    app.event_bus.publish(NOTIFY_BALLOON, BalloonNotifyData(title=title, message=message))


# ---------------------------------------------------------------------------
# Tab 1 — Application Updates (winget)
# ---------------------------------------------------------------------------

class _AppUpdatesTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.app = None
        self._updates: List[AppUpdate] = []
        self._loaded = False
        self._workers: List = []
        self._op_timer: Optional[QElapsedTimer] = None
        self._updates_listener = None
        self._busy_owner = ""
        self._setup_ui()

    def set_app(self, app) -> None:
        self.app = app
        self._package_activity.set_app(app)
        self._scan_status.set_app(app)
        self._scan_changes.set_changes(scan_history.last_changes(
            getattr(app, "app_data_dir", None), "winget"))
        self._restore_sort()

    def set_updates_listener(self, cb) -> None:
        """cb(updates: List[AppUpdate]) — called whenever the fetched list
        changes, so UpdatesModule can dispatch the msstore subset to the
        Store tab without a second winget call."""
        self._updates_listener = cb

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        # Toolbar
        toolbar = QHBoxLayout()
        self._refresh_btn = QPushButton("Refresh")
        self._update_sel_btn = QPushButton("Update Selected")
        self._update_all_btn = QPushButton("Update All")
        self._update_visible_btn = QPushButton("Update Visible")
        self._details_btn = QPushButton("Package Details")
        self._block_btn = QPushButton("Add to Blocklist")
        self._export_btn = QPushButton("Export CSV")
        self._update_sel_btn.setEnabled(False)
        self._update_all_btn.setEnabled(False)
        self._update_visible_btn.setEnabled(False)
        self._details_btn.setEnabled(False)
        self._block_btn.setEnabled(False)
        self._status_lbl = QLabel("Click Refresh to check for updates.")
        toolbar.addWidget(self._refresh_btn)
        toolbar.addWidget(self._update_sel_btn)
        toolbar.addWidget(self._update_all_btn)
        toolbar.addWidget(self._update_visible_btn)
        toolbar.addWidget(self._details_btn)
        toolbar.addWidget(self._block_btn)
        toolbar.addWidget(self._export_btn)
        toolbar.addStretch()
        toolbar.addWidget(self._status_lbl)
        layout.addLayout(toolbar)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Filter:"))
        self._filter_edit = QLineEdit()
        self._filter_edit.setPlaceholderText("Filter by name, id, or source…")
        self._filter_edit.setClearButtonEnabled(True)
        filter_row.addWidget(self._filter_edit, 1)
        self._source_filter = QComboBox()
        self._source_filter.addItem("All sources", None)
        self._source_filter.addItem("winget", "winget")
        self._source_filter.addItem("Microsoft Store", "msstore")
        self._result_filter = QComboBox()
        self._result_filter.addItem("All results", None)
        self._result_filter.addItem("Confirmed", "confirmed")
        self._result_filter.addItem("Failed / not confirmed", "unconfirmed")
        filter_row.addWidget(self._source_filter)
        filter_row.addWidget(self._result_filter)
        layout.addLayout(filter_row)

        # Progress bar (thin strip)
        self._progress = QProgressBar()
        self._progress.setTextVisible(False)
        self._progress.setFixedHeight(4)
        self._progress.hide()
        layout.addWidget(self._progress)

        # Updates table
        self._table = QTableWidget(0, 6)
        self._table.setHorizontalHeaderLabels(["Name", "ID", "Installed version", "Available", "Source", "Result"])
        for c in range(6):
            self._table.horizontalHeader().setSectionResizeMode(c, QHeaderView.ResizeMode.Interactive)
        self._table.setColumnWidth(0, 240)
        self._table.setColumnWidth(1, 180)
        self._table.setColumnWidth(2, 130)
        self._table.setColumnWidth(3, 130)
        self._table.setColumnWidth(4, 110)
        self._table.setColumnWidth(5, 120)
        center_header(self._table)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.itemSelectionChanged.connect(self._on_selection_changed)
        self._table.cellDoubleClicked.connect(lambda _r, _c: self._do_details())
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._show_row_menu)

        # Log output
        self._log = QPlainTextEdit()
        self._log.setReadOnly(True)
        self._log.setMaximumBlockCount(5000)
        set_role(self._log, "mono")

        # A drag handle between table and log, not a fixed 120px cap on the
        # log -- a user watching a long winget run had no way to see more
        # than a few lines of it, or to give the log space back to the table
        # once it was done.
        self._empty_state = EmptyState('check', "All up to date", "No offers were returned by the latest successful scan.", "Check again")
        self._empty_state.action_triggered.connect(self._do_refresh)
        self._empty_state.hide()
        layout.addWidget(self._empty_state, 1)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self._table)
        self._package_activity = ActivityWidget(package=True)
        splitter.addWidget(self._package_activity)
        splitter.addWidget(self._log)
        splitter.setSizes([320, 160, 120])
        layout.addWidget(splitter, 1)
        self._excluded_offers = ExcludedOffers()
        layout.addWidget(self._excluded_offers)
        self._scan_changes = _ScanChanges()
        layout.addWidget(self._scan_changes)
        self._scan_status = _ScanStatusLabel("winget", self)
        layout.addWidget(self._scan_status)

        self._refresh_btn.clicked.connect(self._do_refresh)
        self._update_sel_btn.clicked.connect(self._do_update_selected)
        self._update_all_btn.clicked.connect(self._do_update_all)
        self._update_visible_btn.clicked.connect(self._do_update_visible)
        self._details_btn.clicked.connect(self._do_details)
        self._block_btn.clicked.connect(self._do_add_blocklist)
        self._export_btn.clicked.connect(self._do_export_offers)
        self._filter_edit.textChanged.connect(self._apply_filter)
        self._source_filter.currentIndexChanged.connect(lambda _i: self._apply_filter(self._filter_edit.text()))
        self._result_filter.currentIndexChanged.connect(lambda _i: self._apply_filter(self._filter_edit.text()))
        self._table.horizontalHeader().sectionClicked.connect(self._sort_by)

    def auto_scan(self):
        """Trigger a refresh if this tab hasn't been loaded yet."""
        if not self._loaded:
            self._loaded = True
            self._do_refresh()

    def _on_selection_changed(self) -> None:
        has_sel = bool(self._table.selectedIndexes())
        self._details_btn.setEnabled(has_sel)
        self._block_btn.setEnabled(has_sel)
        rows = self._table.selectionModel().selectedRows()
        item = self._table.item(rows[0].row(), 1) if rows else None
        self._package_activity.set_package(item.text() if item else None)

    def _patterns(self) -> list[dict]:
        return load_exclusions(self.app) if self.app else []

    # ------------------------------------------------------------------
    # Worker functions — Worker passes itself as first argument, so all
    # callables passed to Worker() must accept a leading `worker` param.
    # ------------------------------------------------------------------

    def _do_refresh(self):
        if getattr(self, "_scan_worker", None) is not None or getattr(self, "_installing", False):
            return
        self._empty_state.action_button.setEnabled(False)
        self._empty_state.title_label.setText("Checking for updates")
        self._empty_state.set_variant("loading", progress_text="Reading available updates; no installation is started.")
        self._empty_state.show()
        self._table.hide()
        overview = getattr(self, "_overview", None)
        if overview is not None:
            overview.scan_failed("apps", "Scan in progress")
        AppFactsIndex.invalidate()
        self._loaded = True
        self._refresh_btn.setEnabled(False)
        self._update_sel_btn.setEnabled(False)
        self._update_all_btn.setEnabled(False)
        self._update_visible_btn.setEnabled(False)
        self._status_lbl.setText("Checking for updates...")
        self._progress.setRange(0, 0)
        self._progress.show()
        self._table.setRowCount(0)

        def _fetch(worker):
            return fetch_updates()

        w = Worker(_fetch)
        _start_scan(self, w)

    def _on_updates(self, updates: List[AppUpdate]):
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates", "scan_complete", f"App update scan: {len(updates)} available", {"available": len(updates), "kind": "winget"})
        if not _widget_valid(self._table) or not _widget_valid(self._status_lbl):
            return
        raw_offers = updates
        updates = self._partition_offers(raw_offers)
        self._updates = updates
        self._scan_changes.set_changes(scan_history.record(
            getattr(self.app, "app_data_dir", None), "winget", raw_offers))
        self._restore_sort()
        self._scan_status.record(len(updates))
        self._refresh_btn.setEnabled(True)
        self._progress.hide()
        self._render_table()
        self._status_lbl.setText(f"{len(updates)} update(s) available.")
        self._sync_action_buttons()
        if self._updates_listener:
            self._updates_listener(updates)

    def _partition_offers(self, offers):
        self._all_offers = offers
        entries = self._patterns()
        self._excluded_offers.set_offers([(u.name, u.winget_id) for u in offers], entries)
        return [u for u in offers if not is_blocked(u.name, u.winget_id, entries)]

    def refresh_exclusions(self):
        if hasattr(self, "_all_offers") and not getattr(self, "_installing", False):
            self._updates = self._partition_offers(self._all_offers)
            self._render_table()
            self._status_lbl.setText(f"{len(self._updates)} update(s) available.")
            self._sync_action_buttons()
            if self._updates_listener:
                self._updates_listener(self._updates)

    def set_maintenance_busy(self, owner) -> None:
        """Another operation (this app or another process) holds the machine."""
        self._busy_owner = owner or ""
        self._sync_action_buttons()

    def _sync_action_buttons(self) -> None:
        busy = bool(getattr(self, "_busy_owner", ""))
        idle = (not getattr(self, "_installing", False)
                and getattr(self, "_scan_worker", None) is None)
        has = bool(getattr(self, "_updates", []))
        visible = bool(self._visible_rows()) if self._table.rowCount() else False
        self._update_sel_btn.setEnabled(has and idle and not busy)
        self._update_all_btn.setEnabled(has and idle and not busy)
        self._update_visible_btn.setEnabled(has and idle and not busy and visible)

    def _render_table(self, results: Optional[dict] = None) -> None:
        apply_table_style(self._table)
        self._table.setRowCount(len(self._updates))
        for row, u in enumerate(self._updates):
            self._table.setItem(row, 0, centered_item(u.name))
            self._table.setItem(row, 1, centered_item(u.winget_id))
            self._table.setItem(row, 2, centered_item(u.installed_version))
            self._table.setItem(row, 3, centered_item(u.available_version))
            self._table.setItem(row, 4, centered_item(u.source))
            result_text = (results or {}).get(u.winget_id, "")
            result_item = centered_item(result_text)
            if result_text in ("CONFIRMED", "LIKELY OK"):
                result_item.setForeground(QColor(semantic("success")))
            elif result_text:
                result_item.setForeground(QColor(semantic("warning")))
            self._table.setItem(row, 5, result_item)
            bind_row(self._table, row, u, safety=False)
        self._on_selection_changed()
        self._apply_filter(self._filter_edit.text())
        self._empty_state.title_label.setText("All apps are up to date")
        self._empty_state.set_variant("empty", reason="Winget scanned installed packages — no newer versions are pending right now.")
        self._empty_state.setVisible(not self._updates)
        self._table.setVisible(bool(self._updates))
        overview = getattr(self, "_overview", None)
        if overview is not None:
            overview.set_apps(self._updates)

    def _apply_filter(self, text: str) -> None:
        text = (text or "").strip().lower()
        source = self._source_filter.currentData()
        result_want = self._result_filter.currentData()
        for row in range(self._table.rowCount()):
            show = True
            if text:
                show = any(self._table.item(row, col) is not None
                           and text in self._table.item(row, col).text().lower()
                           for col in (0, 1, 4))
            if show and source:
                item = self._table.item(row, 4)
                show = item is not None and item.text().casefold() == source.casefold()
            if show and result_want:
                item = self._table.item(row, 5)
                value = (item.text() if item is not None else "").strip()
                confirmed = value in ("CONFIRMED", "LIKELY OK")
                show = confirmed if result_want == "confirmed" else (bool(value) and not confirmed)
            self._table.setRowHidden(row, not show)
        self._sync_action_buttons()

    def _visible_rows(self) -> list:
        return [row for row in range(self._table.rowCount())
                if not self._table.isRowHidden(row)]

    def _visible_update_ids(self) -> List[str]:
        return [self._updates[row].winget_id for row in self._visible_rows()
                if row < len(self._updates)]

    @staticmethod
    def _sort_key_for(section):
        def key(u):
            if section == 0:
                return u.name.casefold()
            if section == 1:
                return u.winget_id.casefold()
            if section == 2:
                return _version_key(u.installed_version)
            if section == 3:
                return _version_key(u.available_version)
            if section == 4:
                return (u.source or "").casefold()
            return ""
        return key

    def _saved_sort(self):
        config = getattr(self.app, "config", None) if self.app else None
        saved = config.get("updates.sort_apps", {}) if config else {}
        section = saved.get("section") if isinstance(saved, dict) else None
        if isinstance(section, int) and 0 <= section <= 5:
            return section, bool(saved.get("asc", True))
        return None

    def _restore_sort(self) -> None:
        choice = self._saved_sort()
        if choice:
            self._updates.sort(key=self._sort_key_for(choice[0]), reverse=not choice[1])

    def _sort_by(self, section: int) -> None:
        if getattr(self, "_installing", False):
            return
        saved = self._saved_sort()
        asc = not (saved is not None and saved[0] == section and saved[1])
        self._updates.sort(key=self._sort_key_for(section), reverse=not asc)
        if self.app:
            self.app.config.set("updates.sort_apps", {"section": section, "asc": asc})
            self.app.config.save()
        self._render_table()

    def _on_error(self, err_str: str):
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates", "install_failed" if getattr(self, "_installing", False) else "scan_failed", "Update operation failed", {"error": err_str[:500]}, "error")
        self._installing = False
        if not _widget_valid(self):
            return
        self._empty_state.action_button.setEnabled(True)
        self._empty_state.title_label.setText("Could not check updates")
        self._empty_state.set_variant("error", reason=err_str)
        self._empty_state.show()
        self._table.hide()
        overview = getattr(self, "_overview", None)
        if overview is not None:
            overview.scan_failed("apps", err_str)
        self._refresh_btn.setEnabled(True)
        self._sync_action_buttons()
        self._progress.hide()
        self._status_lbl.setText(f"Error: {err_str}")

    def _do_update_selected(self):
        selected_rows = {i.row() for i in self._table.selectedIndexes()}
        if not selected_rows:
            return
        ids = [self._updates[r].winget_id for r in selected_rows if r < len(self._updates)]
        self._run_updates(ids)

    def _do_update_all(self):
        # Routed through the same per-item loop as "Update Selected" so every
        # package gets real progress and an isolated pass/fail, instead of one
        # opaque `winget upgrade --all` call.
        self._run_updates([u.winget_id for u in self._updates])

    def _do_update_visible(self) -> None:
        """Update only the rows the current filter/search leaves visible (#10)."""
        ids = self._visible_update_ids()
        if ids:
            self._run_updates(ids)

    def _run_updates(self, ids: List[str]):
        if getattr(self, "_installing", False) or getattr(self, "_scan_worker", None) is not None:
            return
        if not ids:
            return
        self._installing = True
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates", "install_start", "App update batch started")
        self._empty_state.action_button.setEnabled(False)
        self._refresh_btn.setEnabled(False)
        self._update_sel_btn.setEnabled(False)
        self._update_all_btn.setEnabled(False)
        self._update_visible_btn.setEnabled(False)
        self._log.clear()
        self._progress.setRange(0, len(ids))
        self._progress.setValue(0)
        self._progress.show()
        self._op_timer = QElapsedTimer()
        self._op_timer.start()

        targets = {u.winget_id: u.available_version for u in self._updates if u.winget_id in ids}
        befores = {u.winget_id: u.installed_version for u in self._updates if u.winget_id in ids}
        names = {u.winget_id: u.name for u in self._updates if u.winget_id in ids}
        offers = {u.winget_id: u for u in self._updates if u.winget_id in ids}
        app = self.app
        verify = bool(self.app.config.get("updates.verify_after_update", True)) if self.app else True

        @maintenance_worker("Updates install")
        def _run(worker):
            from modules.updates.restore_before import ensure_restore_point
            ensure_restore_point(app, "app updates", worker.signals.log_line.emit)
            outcomes = {}
            stopped_reason = ""
            run_checkpoint.begin(app.app_data_dir, ["winget"], "manual")
            for i, wid in enumerate(ids):
                if stopped_reason:
                    outcomes[wid] = UpdateOutcome(wid, "SKIPPED", stopped_reason)
                    record_winget_activity(app, offers[wid], outcomes[wid], "manual", worker.signals.log_line.emit)
                    worker.signals.log_line.emit(f"SKIPPED {wid}: {stopped_reason}")
                    worker.signals.progress.emit(i + 1)
                    continue
                if worker.is_cancelled:
                    worker.signals.log_line.emit("Cancelled.")
                    break
                worker.signals.log_line.emit(f"Updating {wid}...")
                run_checkpoint.item(app.app_data_dir, f"winget:{wid}", "started",
                                    f"{befores.get(wid, '')} -> {targets.get(wid, '')}")
                try:
                    outcome = install_update(
                        wid, lambda line: worker.signals.log_line.emit(line),
                        is_cancelled=lambda: worker.is_cancelled,
                        target_version=targets.get(wid, ""),
                        before_version=befores.get(wid, ""),
                        package_name=names.get(wid, ""),
                        verify=verify,
                    )
                except Exception as exc:
                    record_winget_activity(app, offers[wid], UpdateOutcome(wid, "FAILED", str(exc)),
                                           "manual", worker.signals.log_line.emit)
                    run_checkpoint.item(app.app_data_dir, f"winget:{wid}", "failed", str(exc))
                    raise
                worker.signals.log_line.emit(f"  {outcome.state}: {outcome.detail}")
                outcomes[wid] = outcome
                record_winget_activity(app, offers[wid], outcome, "manual", worker.signals.log_line.emit)
                run_checkpoint.item(app.app_data_dir, f"winget:{wid}",
                                    "installed" if outcome else "failed", outcome.detail)
                if outcome.state == "STILL RUNNING":
                    stopped_reason = outcome.detail
                worker.signals.progress.emit(i + 1)
            run_checkpoint.finish(app.app_data_dir,
                                  "cancelled" if worker.is_cancelled else "completed")
            return outcomes

        w = Worker(_run)
        w.signals.log_line.connect(self._log.appendPlainText)
        w.signals.progress.connect(self._progress.setValue)
        w.signals.result.connect(self._on_update_done)
        w.signals.cancelled.connect(self._on_update_cancelled)
        w.signals.error.connect(self._on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_update_cancelled(self):
        self._installing = False
        if not _widget_valid(self._progress):
            return
        self._progress.hide()
        self._empty_state.action_button.setEnabled(True)
        self._refresh_btn.setEnabled(True)
        self._sync_action_buttons()
        self._status_lbl.setText("App updates cancelled.")

    def _on_update_done(self, outcomes: dict):
        from core.timeline import record
        count = sum(bool(o) for o in outcomes.values())
        failed = sum(getattr(o, "state", "") in ("FAILED", "BROKEN", "STILL RUNNING") for o in outcomes.values())
        record(getattr(self.app, "app_data_dir", None), "updates", "install_failed" if failed else "install_complete", f"App updates: {count}/{len(outcomes)} confirmed installed", {"installed": count, "attempted": len(outcomes), "failed": failed}, "error" if failed else "warning" if count < len(outcomes) else "info")
        self._installing = False
        if not _widget_valid(self._progress):
            return
        self._package_activity.refresh()
        self._sync_action_buttons()
        self._empty_state.action_button.setEnabled(True)
        self._refresh_btn.setEnabled(True)
        self._progress.hide()
        confirmed = sum(1 for o in outcomes.values() if o)
        _maybe_toast(
            self.app, self._op_timer, "App updates finished",
            f"{confirmed}/{len(outcomes)} package(s) confirmed updated.",
        )
        self._auto_blocklist_unfixable(outcomes)
        if outcomes:
            self._verify_after(outcomes)
        else:
            self._do_refresh()

    def _auto_blocklist_unfixable(self, outcomes: dict) -> None:
        """Blocklist packages that will always re-appear as updates.

        DIFF_TECH: winget cannot upgrade across install technologies.
        UPDATED_UNVERIFIED: winget said it installed but can never read the
        version back, so every future scan re-offers the same update.
        """
        from core.winget_list import DIFF_TECH, UPDATED_UNVERIFIED
        reasons = {
            DIFF_TECH: "not updatable via winget",
            UPDATED_UNVERIFIED: "version unverifiable — would always re-appear",
        }
        for wid, o in outcomes.items():
            reason = reasons.get(o.state)
            if reason and self.app:
                add_exclusion(self.app, wid, reason, origin="auto")
                self._log.appendPlainText(
                    f"  → {wid} added to blocklist ({reason})."
                )

    def _verify_after(self, outcomes: dict) -> None:
        """Re-scan for the table only: each package's verdict already came from
        reading ITS installed version back (install_update), never from being
        absent from this list -- a failed re-scan would make every package look updated."""
        def _fetch(worker):
            return fetch_updates()

        w = Worker(_fetch)
        _start_scan(self, w, lambda after: self._on_verify_done(outcomes, after))

    def _on_verify_done(self, outcomes: dict, after_updates: List[AppUpdate]) -> None:
        if not widget_is_valid(self._table) or not widget_is_valid(self._status_lbl):
            return
        def _result_text(o):
            if o.state == "UPDATED":
                return "CONFIRMED"
            if o.state == "UPDATED?":
                return "LIKELY OK"
            return o.state
        results = {wid: _result_text(o) for wid, o in outcomes.items()}
        after_updates = self._partition_offers(after_updates)
        self._updates = after_updates
        self._scan_status.record(len(after_updates))
        self._render_table(results)
        confirmed = sum(1 for o in outcomes.values() if o)
        not_confirmed = [f"{wid}: {o.detail}" for wid, o in outcomes.items() if not o]
        self._status_lbl.setText(f"Verified — {confirmed}/{len(outcomes)} confirmed updated.")
        if not_confirmed:
            self._log.appendPlainText("\nNot confirmed:\n  " + "\n  ".join(not_confirmed))
        self._sync_action_buttons()
        if self._updates_listener:
            self._updates_listener(after_updates)

    def _do_details(self) -> None:
        rows = sorted({i.row() for i in self._table.selectedIndexes()})
        if not rows or rows[0] >= len(self._updates):
            return
        winget_id = self._updates[rows[0]].winget_id
        self._log.clear()
        self._log.appendPlainText(f"> winget show --id {winget_id} --exact\n")

        def _run(worker):
            show_package_details(winget_id, lambda line: worker.signals.log_line.emit(line))
            return None

        w = Worker(_run)
        w.signals.log_line.connect(self._log.appendPlainText)
        def _details_error(err: str):
            if _widget_valid(self._log):
                self._log.appendPlainText(f"Details error: {err}")
        w.signals.error.connect(_details_error)
        w.signals.finished.connect(lambda _w=w: self._workers.remove(_w) if _w in self._workers else None)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _do_add_blocklist(self) -> None:
        rows = sorted({i.row() for i in self._table.selectedIndexes()})
        if not rows or self.app is None or rows[0] >= len(self._updates):
            return
        u = self._updates[rows[0]]
        add_pattern(self.app, u.winget_id)
        self._status_lbl.setText(f"Blocked: {u.winget_id}")
        self._do_refresh()

    def _visible_app_updates(self):
        return [self._updates[row] for row in self._visible_rows()
                if row < len(self._updates)]

    def _do_export_offers(self) -> None:
        offers = self._visible_app_updates()
        if not offers:
            self._status_lbl.setText("Nothing visible to export.")
            return
        path = _save_csv(self, "Export app update offers", "app-update-offers.csv",
                         app_offers_to_csv(offers))
        if path:
            self._status_lbl.setText(f"Exported {len(offers)} offer(s) to {path}")

    def _show_row_menu(self, pos) -> None:
        row = self._table.rowAt(pos.y())
        if not 0 <= row < len(self._updates):
            return
        self._table.selectRow(row)
        update = self._updates[row]
        can_update = self._update_sel_btn.isEnabled()
        menu = QMenu(self._table)
        menu.addAction("Update", self._do_update_selected).setEnabled(can_update)
        menu.addAction("Package Details", self._do_details)
        menu.addAction("Add to Blocklist", self._do_add_blocklist)
        menu.addSeparator()
        menu.addAction("Copy ID",
                       lambda: QApplication.clipboard().setText(update.winget_id))
        menu.addAction("Export visible offers CSV...", self._do_export_offers)
        menu.exec(self._table.viewport().mapToGlobal(pos))

    def _cancel_all(self) -> None:
        self._scan_worker = None
        retire(self._workers)


# ---------------------------------------------------------------------------
# Tab 2 — Windows Updates (COM)
# ---------------------------------------------------------------------------

class _WinUpdatesTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.app = None
        self._updates: List[WindowsUpdate] = []
        #: AMD display drivers the hold keeps out: shown, never selectable.
        self._held: List[WindowsUpdate] = []
        self._loaded = False
        self._workers: List = []
        self._op_timer: Optional[QElapsedTimer] = None
        self._busy_owner = ""
        #: A download is in flight: buttons stay disabled but no install runs.
        self._downloading = False
        #: The install/download worker Stop may cancel (never a scan worker).
        self._op_worker = None
        self._setup_ui()

    def set_app(self, app) -> None:
        self.app = app
        self._scan_status.set_app(app)
        self._scan_changes.set_changes(scan_history.last_changes(
            getattr(app, "app_data_dir", None), "wu"))
        self._restore_wu_sort()

    def set_maintenance_busy(self, owner) -> None:
        self._busy_owner = owner or ""
        self._sync_install_button()

    def _sync_install_button(self) -> None:
        busy = bool(getattr(self, "_busy_owner", ""))
        idle = not getattr(self, "_installing", False) and not getattr(self, "_downloading", False)
        can = any(not u.pending_restart for u in getattr(self, "_updates", []))
        self._install_btn.setEnabled(can and not busy and idle)
        visible = any(not u.pending_restart for u in self._visible_wu_updates())
        self._install_visible_btn.setEnabled(visible and not busy and idle)
        selected = self._selected_wu_updates()
        self._download_btn.setEnabled(bool(selected) and not busy and idle)
        self._download_visible_btn.setEnabled(visible and not busy and idle)
        self._drivers_btn.setEnabled(
            any(self._is_driver(u) for u in (selected or self._updates)) and idle)
        self._stop_btn.setEnabled(bool(self._op_worker) and not idle)

    @staticmethod
    def _is_driver(update) -> bool:
        return bool(getattr(update, "driver", False)
                    or wu_categories.category_of(update) == wu_categories.DRIVER)

    def _selected_wu_rows(self) -> list:
        return sorted({i.row() for i in self._table.selectedIndexes()})

    def _selected_wu_updates(self) -> List[WindowsUpdate]:
        return [self._updates[r] for r in self._selected_wu_rows()
                if r < len(self._updates) and not self._updates[r].pending_restart]

    def _visible_wu_rows(self) -> list:
        return [row for row in range(self._table.rowCount())
                if not self._table.isRowHidden(row)]

    def _visible_wu_updates(self) -> List[WindowsUpdate]:
        return [self._updates[row] for row in self._visible_wu_rows()
                if row < len(self._updates) and not self._updates[row].pending_restart]

    def _apply_wu_filters(self) -> None:
        query = self._wu_search.text().strip().casefold()
        severity = self._wu_severity.currentData()
        classification = self._wu_classification.currentData()
        restart = self._wu_restart.currentData()
        downloaded = self._wu_download.currentData()
        category = self._wu_category.currentData()
        for row, update in enumerate(self._updates):
            show = True
            if query:
                haystack = " ".join((
                    update.kb or "", update.title or "", update.classification or "",
                    " ".join(getattr(update, "security_bulletins", None) or []),
                    " ".join(getattr(update, "cve_ids", None) or []),
                )).casefold()
                show = query in haystack
            if show and severity:
                current = (severity_text(update) or "").casefold()
                show = current in ("", "—") if severity == "unspecified" else severity in current
            if show and classification:
                show = (update.classification or "").casefold() == classification.casefold()
            if show and restart:
                show = str(update.reboot or "") == restart
            if show and downloaded is not None:
                show = bool(getattr(update, "downloaded", False)) == downloaded
            if show and category:
                show = wu_categories.category_of(update) == category
            self._table.setRowHidden(row, not show)
        filtering = bool(query or severity or classification or restart
                         or downloaded is not None or category)
        for row in range(len(self._updates), self._table.rowCount()):
            self._table.setRowHidden(row, filtering)
        self._sync_install_button()

    def _rebuild_classification_filter(self, updates) -> None:
        current = self._wu_classification.currentData()
        values = sorted({(u.classification or "Unknown") for u in updates})
        self._wu_classification.blockSignals(True)
        self._wu_classification.clear()
        self._wu_classification.addItem("Any classification", None)
        for value in values:
            self._wu_classification.addItem(value, value)
        index = self._wu_classification.findData(current)
        self._wu_classification.setCurrentIndex(max(0, index))
        self._wu_classification.blockSignals(False)

    def _wu_sort_key_for(self, section: int):
        severity_rank = {"critical": 0, "important": 1, "moderate": 2, "low": 3}
        reboot_rank = {"1": 0, "2": 1, "0": 2}

        def key(u: WindowsUpdate):
            if section == 0:
                return _version_key(str(u.kb or "").replace("KB", "").split(",")[0])
            if section == 1:
                return (u.title or "").casefold()
            if section == 2:
                return (u.classification or "").casefold()
            if section == 3:
                return severity_rank.get((u.severity or "").casefold(), 9)
            if section == 4:
                return u.size_mb or 0
            if section == 5:
                return reboot_rank.get(str(u.reboot or ""), 9)
            if section == 6:
                return u.release_date or ""
            return ""
        return key

    def _saved_wu_sort(self):
        config = getattr(self.app, "config", None) if self.app else None
        saved = config.get("updates.sort_wu", {}) if config else {}
        section = saved.get("section") if isinstance(saved, dict) else None
        if isinstance(section, int) and 0 <= section <= 7:
            return section, bool(saved.get("asc", True))
        return None

    def _restore_wu_sort(self) -> None:
        choice = self._saved_wu_sort()
        if choice:
            self._updates.sort(key=self._wu_sort_key_for(choice[0]), reverse=not choice[1])

    def _sort_wu_by(self, section: int) -> None:
        if getattr(self, "_installing", False):
            return
        saved = self._saved_wu_sort()
        asc = not (saved is not None and saved[0] == section and saved[1])
        self._updates.sort(key=self._wu_sort_key_for(section), reverse=not asc)
        if self.app:
            self.app.config.set("updates.sort_wu", {"section": section, "asc": asc})
            self.app.config.save()
        self._render_table()

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        self._error_banner = ErrorBanner()
        self._error_banner.hide()
        layout.addWidget(self._error_banner)

        # Reboot pending banner, with the one action it implies.
        self._reboot_row = QWidget()
        reboot_lay = QHBoxLayout(self._reboot_row)
        reboot_lay.setContentsMargins(0, 0, 0, 0)
        self._reboot_banner = QLabel("A system reboot is pending.")
        set_role(self._reboot_banner, "statusWarning")
        self._restart_btn = QPushButton("Restart now")
        self._restart_btn.setToolTip(
            "Ask Windows to restart in 60 seconds so a pending update can finish. "
            "Save your work first; run 'shutdown /a' to cancel.")
        self._restart_btn.clicked.connect(self._do_restart)
        reboot_lay.addWidget(self._reboot_banner, 1)
        reboot_lay.addWidget(self._restart_btn)
        self._reboot_row.hide()
        layout.addWidget(self._reboot_row)

        # Toolbar
        toolbar = QHBoxLayout()
        self._refresh_btn = QPushButton("Refresh")
        self._download_btn = QPushButton("Download Selected")
        self._download_visible_btn = QPushButton("Download Visible")
        self._stop_btn = QPushButton("Stop")
        self._install_btn = QPushButton("Install Selected")
        self._install_visible_btn = QPushButton("Install Visible")
        self._drivers_btn = QPushButton("Driver Manager")
        self._details_btn = QPushButton("Details")
        self._hide_btn = QPushButton("Hide Selected")
        self._block_btn = QPushButton("Add to Blocklist")
        self._history_btn = QPushButton("History")
        self._open_btn = QPushButton("Open Settings")
        self._download_btn.setEnabled(False)
        self._download_visible_btn.setEnabled(False)
        self._stop_btn.setEnabled(False)
        self._stop_btn.setToolTip(
            "Stop before the next update. A download or installer already in "
            "flight is allowed to finish; completed changes remain.")
        self._install_btn.setEnabled(False)
        self._install_visible_btn.setEnabled(False)
        self._drivers_btn.setEnabled(False)
        self._drivers_btn.setToolTip(
            "Driver-class Windows Update offers are approved and installed per "
            "device in Driver Manager, not swept into an automatic run.")
        self._details_btn.setEnabled(False)
        self._hide_btn.setEnabled(False)
        self._block_btn.setEnabled(False)
        self._status_lbl = QLabel("Click Refresh to check for Windows Updates.")
        toolbar.addWidget(self._refresh_btn)
        toolbar.addWidget(self._download_btn)
        toolbar.addWidget(self._download_visible_btn)
        toolbar.addWidget(self._stop_btn)
        toolbar.addWidget(self._install_btn)
        toolbar.addWidget(self._install_visible_btn)
        toolbar.addWidget(self._drivers_btn)
        toolbar.addWidget(self._details_btn)
        toolbar.addWidget(self._hide_btn)
        toolbar.addWidget(self._block_btn)
        toolbar.addWidget(self._history_btn)
        toolbar.addWidget(self._open_btn)
        toolbar.addStretch()
        toolbar.addWidget(self._status_lbl)
        layout.addLayout(toolbar)

        filters_row = QHBoxLayout()
        self._wu_search = QLineEdit()
        self._wu_search.setPlaceholderText("Search KB, title, classification…")
        self._wu_search.setClearButtonEnabled(True)
        self._wu_severity = QComboBox()
        for label, value in (("Any severity", None), ("Critical", "critical"),
                             ("Important", "important"), ("Moderate", "moderate"),
                             ("Low", "low"), ("Unspecified", "unspecified")):
            self._wu_severity.addItem(label, value)
        self._wu_classification = QComboBox()
        self._wu_classification.addItem("Any classification", None)
        self._wu_restart = QComboBox()
        for label, value in (("Any restart behaviour", None), ("Requires restart", "1"),
                             ("May request restart", "2"), ("Never restarts", "0")):
            self._wu_restart.addItem(label, value)
        self._wu_download = QComboBox()
        for label, value in (("Any download state", None), ("Downloaded", True),
                             ("Not downloaded", False)):
            self._wu_download.addItem(label, value)
        self._wu_category = QComboBox()
        self._wu_category.addItem("Any category", None)
        for key in (wu_categories.SECURITY, wu_categories.QUALITY, wu_categories.FEATURE,
                    wu_categories.DRIVER, wu_categories.PREVIEW, wu_categories.DOTNET,
                    wu_categories.DEFENDER, wu_categories.OTHER):
            self._wu_category.addItem(wu_categories.LABELS[key], key)
        for widget in (self._wu_search, self._wu_severity, self._wu_classification,
                       self._wu_restart, self._wu_download, self._wu_category):
            filters_row.addWidget(widget, 1 if widget is self._wu_search else 0)
        layout.addLayout(filters_row)

        opts_row = QHBoxLayout()
        self._chk_hidden = QCheckBox("Show hidden updates")
        opts_row.addWidget(self._chk_hidden)
        opts_row.addStretch()
        layout.addLayout(opts_row)

        self._progress = QProgressBar()
        self._progress.setTextVisible(False)
        self._progress.setFixedHeight(4)
        self._progress.hide()
        layout.addWidget(self._progress)

        self._table = QTableWidget(0, 8)
        self._table.setHorizontalHeaderLabels(
            ["KB", "Title", "Classification", "Severity", "Download",
             "Restart", "Released", "Result"]
        )
        self._table.horizontalHeader().setStretchLastSection(False)
        for col in range(8):
            self._table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
        for col, width in enumerate((100, 260, 140, 100, 90, 80, 110, 120)):
            self._table.setColumnWidth(col, width)
        center_header(self._table)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.itemSelectionChanged.connect(self._on_selection_changed)
        self._table.cellDoubleClicked.connect(lambda _r, _c: self._do_details())
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._show_row_menu)

        self._log = QPlainTextEdit()
        self._log.setReadOnly(True)
        self._log.setMaximumBlockCount(5000)
        set_role(self._log, "mono")

        self._empty_state = EmptyState('check', "All up to date", "No offers were returned by the latest successful scan.", "Check again")
        self._empty_state.action_triggered.connect(self._do_refresh)
        self._empty_state.hide()
        layout.addWidget(self._empty_state, 1)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self._table)
        splitter.addWidget(self._log)
        splitter.setSizes([400, 120])
        layout.addWidget(splitter, 1)
        self._excluded_offers = ExcludedOffers()
        layout.addWidget(self._excluded_offers)
        self._scan_changes = _ScanChanges()
        layout.addWidget(self._scan_changes)

        self._refresh_btn.clicked.connect(self._do_refresh)
        self._download_btn.clicked.connect(self._do_download)
        self._download_visible_btn.clicked.connect(self._do_download_visible)
        self._stop_btn.clicked.connect(self._do_stop)
        self._drivers_btn.clicked.connect(self._do_open_driver_manager)
        self._scan_status = _ScanStatusLabel("wu", self)
        layout.addWidget(self._scan_status)
        self._install_btn.clicked.connect(self._do_install)
        self._details_btn.clicked.connect(self._do_details)
        self._hide_btn.clicked.connect(self._do_hide)
        self._block_btn.clicked.connect(self._do_add_blocklist)
        self._history_btn.clicked.connect(self._do_history)
        self._open_btn.clicked.connect(self._do_open_settings)
        self._chk_hidden.toggled.connect(lambda _c: self._do_refresh())
        self._install_visible_btn.clicked.connect(self._do_install_visible)
        self._wu_search.textChanged.connect(lambda _t: self._apply_wu_filters())
        for combo in (self._wu_severity, self._wu_classification,
                      self._wu_restart, self._wu_download, self._wu_category):
            combo.currentIndexChanged.connect(lambda _i: self._apply_wu_filters())
        self._table.horizontalHeader().sectionClicked.connect(self._sort_wu_by)

    def auto_scan(self):
        """Trigger a refresh if this tab hasn't been loaded yet."""
        if not self._loaded:
            self._loaded = True
            self._do_refresh()

        # Check reboot on init
        try:
            if is_reboot_pending():
                self._reboot_row.show()
        except Exception:
            logger.warning("Ignored Exception", exc_info=True)

    def _selected_updates_all(self) -> List[WindowsUpdate]:
        return [self._updates[row] for row in self._selected_wu_rows()
                if row < len(self._updates)]

    def _selection_is_hidden(self) -> bool:
        selected = self._selected_updates_all()
        return bool(selected) and all(u.is_hidden for u in selected)

    def _on_selection_changed(self) -> None:
        has_sel = bool(self._table.selectedIndexes())
        self._hide_btn.setEnabled(has_sel)
        self._hide_btn.setText("Unhide Selected" if self._selection_is_hidden()
                               else "Hide Selected")
        self._block_btn.setEnabled(has_sel)
        self._details_btn.setEnabled(has_sel)
        self._sync_install_button()

    def _patterns(self) -> list[dict]:
        return load_exclusions(self.app) if self.app else []

    def _do_refresh(self):
        if (getattr(self, "_scan_worker", None) is not None
                or getattr(self, "_installing", False)
                or getattr(self, "_downloading", False)):
            return
        self._empty_state.action_button.setEnabled(False)
        self._empty_state.title_label.setText("Checking for updates")
        self._empty_state.set_variant("loading", progress_text="Reading available updates; no installation is started.")
        self._empty_state.show()
        self._table.hide()
        overview = getattr(self, "_overview", None)
        if overview is not None:
            overview.scan_failed("windows", "Scan in progress")
        self._loaded = True
        self._refresh_btn.setEnabled(False)
        self._install_btn.setEnabled(False)
        self._status_lbl.setText("Searching for updates...")
        self._progress.setRange(0, 0)
        self._progress.show()
        self._table.setRowCount(0)

        include_hidden = self._chk_hidden.isChecked()
        patterns = self._patterns()
        include_drivers = self.app.config.get("updates.wu_include_drivers", False) if self.app else False

        def _fetch(worker):
            held: List[WindowsUpdate] = []
            excluded: List[WindowsUpdate] = []
            updates = fetch_pending_updates(
                include_hidden=include_hidden, patterns=patterns, include_drivers=include_drivers,
                held_out=held, excluded_out=excluded,
            )
            return {"updates": updates, "held": held, "excluded": excluded}

        w = COMWorker(_fetch)
        _start_scan(self, w)

    def _on_updates(self, payload) -> None:
        if not _widget_valid(self._table) or not _widget_valid(self._status_lbl):
            return
        updates, held = split_scan(payload)
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates", "scan_complete", f"Windows Update scan: {len(updates)} available, {len(held)} held", {"available": len(updates), "held": len(held), "kind": "wu"})
        self._excluded = payload.get("excluded", []) if isinstance(payload, dict) else []
        self._excluded_offers.set_offers([(u.title, u.kb) for u in self._excluded], self._patterns())
        self._scan_changes.set_changes(scan_history.record(
            getattr(self.app, "app_data_dir", None), "wu",
            list(updates) + list(held) + list(self._excluded)))
        self._scan_status.record(len(updates) + len(held))
        self._updates = updates
        self._held = held
        self._restore_wu_sort()
        self._rebuild_classification_filter(updates + held)
        self._refresh_btn.setEnabled(True)
        self._progress.hide()
        self._render_table()
        summary = wu_categories.summary_line(list(updates) + list(held))
        self._status_lbl.setText(wu_status_text(updates, held)
                                 + (f"  —  {summary}" if summary else ""))
        self._sync_install_button()
        try:
            self._reboot_row.setVisible(is_reboot_pending())
        except Exception:
            logger.warning("Ignored Exception", exc_info=True)

    def _render_table(self, results: Optional[dict] = None) -> None:
        apply_table_style(self._table, size_columns=(4,), date_columns=(6,))
        self._table.setRowCount(len(self._updates))
        for row, u in enumerate(self._updates):
            self._table.setItem(row, 0, centered_item(u.kb))
            title = u.title + ("  [hidden]" if u.is_hidden else "")
            self._table.setItem(row, 1, centered_item(title))
            self._table.setItem(row, 2, centered_item(u.classification))
            self._table.setItem(row, 3, centered_item(severity_text(u)))
            self._table.setItem(row, 4, centered_item(size_text(u)))
            self._table.setItem(row, 5, centered_item(reboot_text(u)))
            self._table.setItem(row, 6, centered_item(u.release_date))
            key = u.kb or u.title
            result_text = (results or {}).get(key, "") or update_status_text(u)
            result_item = centered_item(result_text)
            low_res = result_text.casefold()
            if result_text.startswith("OK"):
                result_item.setForeground(QColor(semantic("success")))
            elif any(tok in low_res for tok in ("restart", "unchanged", "skipped", "pending")):
                result_item.setForeground(QColor(semantic("warning")))
            elif result_text:
                result_item.setForeground(QColor(semantic("error")))
            self._table.setItem(row, 7, result_item)
            if u.pending_restart:
                for col in range(self._table.columnCount()):
                    self._table.item(row, col).setFlags(Qt.ItemFlag.ItemIsEnabled)
        self._render_held_rows()
        self._apply_wu_filters()
        self._empty_state.title_label.setText("Windows is up to date")
        self._empty_state.set_variant("empty", reason="Windows Update scanned for updates — no new updates are pending right now.")
        self._empty_state.setVisible(not self._updates and not self._held)
        self._table.setVisible(bool(self._updates or self._held))
        overview = getattr(self, "_overview", None)
        if overview is not None:
            overview.set_windows(self._updates, self._held)

    def _render_held_rows(self) -> None:
        """Held AMD display drivers go below the installable rows, greyed and
        NOT selectable -- Install/Hide/Blocklist act on selected rows only, so
        nothing on this tab can act on one."""
        base = len(self._updates)
        self._table.setRowCount(base + len(self._held))
        grey = QColor(chrome("text_muted"))
        for i, u in enumerate(self._held):
            row = base + i
            title = u.title + (" [hidden]" if u.is_hidden else "")
            cells = [u.kb, title, u.classification, severity_text(u), size_text(u),
                     reboot_text(u), u.release_date, HELD_TEXT]
            for col, text in enumerate(cells):
                item = centered_item(text)
                item.setFlags(Qt.ItemFlag.ItemIsEnabled)      # not selectable
                item.setForeground(grey)
                item.setToolTip(HELD_TEXT)
                self._table.setItem(row, col, item)

    def _on_error(self, err_str: str):
        scan_failed = not (getattr(self, "_installing", False)
                           or getattr(self, "_downloading", False))
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates", "install_failed" if getattr(self, "_installing", False) else "scan_failed", "Windows Update operation failed", {"error": err_str[:500]}, "error")
        if scan_failed:
            try:
                from modules.updates.wu_health import read_all, summary
                self._log.appendPlainText("Service health: " + summary(read_all()))
            except Exception:
                logger.warning("Could not read Windows Update service health", exc_info=True)
        self._op_worker = None
        self._installing = False
        self._downloading = False
        self._empty_state.action_button.setEnabled(True)
        self._empty_state.title_label.setText("Could not check updates")
        self._empty_state.set_variant("error", reason=err_str)
        self._empty_state.show()
        self._table.hide()
        overview = getattr(self, "_overview", None)
        if overview is not None:
            overview.scan_failed("windows", err_str)
        self._refresh_btn.setEnabled(True)
        self._sync_install_button()
        self._progress.hide()
        self._status_lbl.setText(f"Error: {err_str}")

    def _do_install(self):
        selected_rows = {i.row() for i in self._table.selectedIndexes()}
        if not selected_rows:
            return
        selected = [self._updates[r] for r in selected_rows if r < len(self._updates)
                    and not self._updates[r].pending_restart]
        self._install(selected)

    def _do_install_visible(self):
        self._install(self._visible_wu_updates())

    def _do_download(self):
        selected = self._selected_wu_updates()
        if selected:
            self._download(selected)

    def _do_download_visible(self):
        visible = self._visible_wu_updates()
        if visible:
            self._download(visible)

    def _do_stop(self) -> None:
        worker = self._op_worker
        if worker is None:
            return
        worker.cancel()
        self._stop_btn.setEnabled(False)
        self._status_lbl.setText("Stopping before the next update...")

    def _visible_offer_rows(self):
        rows = []
        for row in self._visible_wu_rows():
            if row < len(self._updates):
                rows.append(self._updates[row])
            else:
                held_index = row - len(self._updates)
                if 0 <= held_index < len(self._held):
                    rows.append(self._held[held_index])
        return rows

    def _do_export_offers(self) -> None:
        offers = self._visible_offer_rows()
        if not offers:
            self._status_lbl.setText("Nothing visible to export.")
            return
        path = _save_csv(self, "Export Windows Update offers",
                         "windows-update-offers.csv", wu_offers_to_csv(offers))
        if path:
            self._status_lbl.setText(f"Exported {len(offers)} offer(s) to {path}")

    def _show_row_menu(self, pos) -> None:
        row = self._table.rowAt(pos.y())
        if row < 0:
            return
        menu = QMenu(self._table)
        if row >= len(self._updates):
            held_index = row - len(self._updates)
            if 0 <= held_index < len(self._held):
                held = self._held[held_index]
                menu.addAction("Copy KB",
                               lambda: QApplication.clipboard().setText(held.kb))
                menu.addAction("Export visible offers CSV...", self._do_export_offers)
                menu.exec(self._table.viewport().mapToGlobal(pos))
            return
        self._table.selectRow(row)
        update = self._updates[row]
        busy = (bool(getattr(self, "_busy_owner", ""))
                or getattr(self, "_installing", False)
                or getattr(self, "_downloading", False)
                or getattr(self, "_scan_worker", None) is not None)
        can_act = not busy and not update.pending_restart
        menu.addAction("Download", lambda: self._download([update])).setEnabled(can_act)
        menu.addAction("Install", lambda: self._install([update])).setEnabled(can_act)
        menu.addAction("Details", self._do_details)
        menu.addAction("Add to Blocklist", self._do_add_blocklist)
        if self._is_driver(update):
            menu.addAction("Driver Manager", self._do_open_driver_manager)
        menu.addSeparator()
        menu.addAction("Copy KB",
                       lambda: QApplication.clipboard().setText(update.kb or update.title))
        menu.addAction("Export visible offers CSV...", self._do_export_offers)
        menu.exec(self._table.viewport().mapToGlobal(pos))

    def _do_open_driver_manager(self) -> None:
        """Driver offers are approved per device in Driver Manager.

        A single selected driver carries its manufacturer or class as a
        filter, so the destination opens on the relevant devices rather than
        the whole inventory.
        """
        if self.app is None:
            return
        payload = None
        drivers = [u for u in self._selected_wu_updates() if self._is_driver(u)]
        if drivers:
            values = {(u.driver_manufacturer or u.driver_class or "").strip()
                      for u in drivers}
            values.discard("")
            if len(values) == 1:
                payload = {"filter": values.pop()}
        try:
            self.app.event_bus.publish(
                NAV_REQUEST_MODULE,
                NavRequestData(module_name="Driver Manager", payload=payload))
        except Exception:
            logger.warning("Could not open Driver Manager", exc_info=True)

    def _download(self, selected):
        if (getattr(self, "_installing", False) or getattr(self, "_downloading", False)
                or getattr(self, "_scan_worker", None) is not None):
            return
        if not selected:
            return
        from core.disk_space import check_wu_preflight
        from modules.updates.windows_updater import download_size_mb
        warnings = []
        reason = check_wu_preflight(download_size_mb(selected, warnings.append))
        if reason:
            self._status_lbl.setText(f"Blocked: {reason}")
            return

        self._downloading = True
        self._refresh_btn.setEnabled(False)
        self._sync_install_button()
        self._log.clear()
        for warning in warnings:
            self._log.appendPlainText(warning)
        self._progress.setRange(0, len(selected))
        self._progress.setValue(0)
        self._progress.show()
        self._op_timer = QElapsedTimer()
        self._op_timer.start()
        self._status_lbl.setText(f"Downloading {len(selected)} update(s)...")
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates", "download_start",
               f"Downloading {len(selected)} Windows update(s)", {"selected": len(selected)})

        def _run(worker):
            return download_updates_iter(
                selected,
                progress_cb=lambda done, total, title: worker.signals.progress.emit(done),
                output_cb=lambda line: worker.signals.log_line.emit(line),
                is_cancelled=lambda: worker.is_cancelled,
            )

        w = COMWorker(_run)
        self._op_worker = w
        self._sync_install_button()
        w.signals.log_line.connect(self._log.appendPlainText)
        w.signals.progress.connect(self._progress.setValue)
        w.signals.result.connect(self._on_download_done)
        w.signals.cancelled.connect(self._on_op_cancelled)
        w.signals.error.connect(self._on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_op_cancelled(self):
        self._op_worker = None
        self._downloading = False
        self._installing = False
        if not _widget_valid(self._progress):
            return
        self._progress.hide()
        self._refresh_btn.setEnabled(True)
        self._empty_state.action_button.setEnabled(True)
        self._sync_install_button()
        self._status_lbl.setText("Operation cancelled.")

    def _on_download_done(self, results: List[DownloadResult]):
        self._op_worker = None
        self._downloading = False
        self._refresh_btn.setEnabled(True)
        self._progress.hide()
        done = sum(1 for r in results if r.success)
        failed = len(results) - done
        self._status_lbl.setText(f"{done}/{len(results)} downloaded."
                                 + (f" {failed} failed." if failed else ""))
        status = {(r.kb or r.title): ("OK - downloaded" if r.success
                                      else f"FAILED - {r.message}")
                  for r in results}
        self._render_table(status)
        self._sync_install_button()
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates",
               "download_failed" if failed else "download_complete",
               f"Windows Update download: {done}/{len(results)}",
               {"downloaded": done, "failed": failed},
               "error" if failed else "info")
        _maybe_toast(
            self.app, self._op_timer, "Windows Update download finished",
            f"{done}/{len(results)} update(s) downloaded. Installation has not started.",
        )

    def _install(self, selected):
        if (getattr(self, "_installing", False) or getattr(self, "_downloading", False)
                or getattr(self, "_scan_worker", None) is not None):
            return
        if not selected:
            return
        feature = [u for u in selected if wu_categories.category_of(u) == wu_categories.FEATURE]
        if feature:
            names = "\n".join(f"• {u.title}" for u in feature[:6])
            if len(feature) > 6:
                names += f"\n… and {len(feature) - 6} more"
            answer = QMessageBox.warning(
                self, "Feature upgrade selected",
                "This is a Windows feature upgrade, not a security or quality update:\n\n"
                + names
                + "\n\nIt can take a long time, may change the build, and cannot always "
                  "be rolled back.\n\nInstall it anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No)
            if answer != QMessageBox.StandardButton.Yes:
                return

        drivers = [u for u in selected if self._is_driver(u)]
        if drivers:
            names = "\n".join(f"* {u.title}" for u in drivers[:6])
            if len(drivers) > 6:
                names += f"\n* and {len(drivers) - 6} more"
            answer = QMessageBox.warning(
                self, "Driver update selected",
                "Windows Update driver packages cannot be matched reliably to one "
                "device from this list:\n\n" + names
                + "\n\nDriver Manager checks a specific device, installs only what it "
                  "finds there, and keeps an undo path. Install these driver packages "
                  "directly from Windows Update anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No)
            if answer != QMessageBox.StandardButton.Yes:
                return

        selected = order_for_install(selected)

        from core.disk_space import check_wu_preflight
        from modules.updates.windows_updater import download_size_mb
        warnings = []
        reason = check_wu_preflight(download_size_mb(selected, warnings.append))
        if reason:
            self._status_lbl.setText(f"Blocked: {reason}")
            return
        from modules.updates.reboot_preflight import assess
        try:
            preflight = assess(getattr(self.app, "app_data_dir", None))
        except Exception:
            logger.warning("Could not build the install preflight", exc_info=True)
            preflight = None
        if preflight is not None and preflight.should_ask:
            if preflight.reasons and preflight.unfinished_run:
                title = "Pending Restart & Incomplete Run"
            elif preflight.reasons:
                title = "Pending Restart Detected"
            else:
                title = "Previous Run Incomplete"
            answer = QMessageBox.warning(
                self, title,
                "\n".join(preflight.evidence_lines()) + "\n\nInstall anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No)
            if answer != QMessageBox.StandardButton.Yes:
                return

        self._refresh_btn.setEnabled(False)
        self._install_btn.setEnabled(False)
        self._log.clear()
        self._installing = True
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates", "install_start", "Windows Update batch started", {"selected": len(selected)})
        self._empty_state.action_button.setEnabled(False)
        for warning in warnings:
            self._log.appendPlainText(warning)
        self._progress.setRange(0, len(selected))
        self._progress.setValue(0)
        self._progress.show()
        self._op_timer = QElapsedTimer()
        self._op_timer.start()

        app = self.app

        @maintenance_worker("Updates install")
        def _run(worker):
            if app is not None and app.config.get("updates.restore_point_before_install", True):
                from core.system_restore import create_restore_point
                worker.signals.log_line.emit("Creating a System Restore point before installing…")
                ok, _out = create_restore_point("Windows Client Tool — before WU install")
                if not ok:
                    raise RuntimeError(
                        "Nothing was installed: the System Restore point could not be created "
                        "(System Restore off or blocked by policy?). Turn off 'Create a System Restore "
                        "point before installing Windows updates' in Settings to install without one.")
                worker.signals.log_line.emit("Restore point created.")

            def _progress(done, total, title):
                worker.signals.progress.emit(done)

            folder = getattr(app, "app_data_dir", None)
            run_checkpoint.begin(folder, ["wu"], "manual")
            for update in selected:
                run_checkpoint.item(folder, f"wu:{update.kb or update.title}", "started", update.title)

            def _result(result):
                record_wu_activity(app, result, "manual", worker.signals.log_line.emit)
                phase = ("installed" if result.success
                         else "reboot_required" if result.pending_restart else "failed")
                run_checkpoint.item(folder, f"wu:{result.kb or result.title}", phase, result.message)

            results = install_updates_iter(
                selected,
                progress_cb=_progress,
                output_cb=lambda line: worker.signals.log_line.emit(line),
                is_cancelled=lambda: worker.is_cancelled,
                result_cb=_result,
            )
            pending = [{"source": "wu", "id": r.kb or r.title, "name": r.title}
                       for r in results if r.pending_restart]
            if pending:
                reboot_reconcile.record(folder, pending)
            run_checkpoint.finish(folder,
                                  "cancelled" if worker.is_cancelled else "completed")
            return results

        w = COMWorker(_run)
        self._op_worker = w
        self._sync_install_button()
        w.signals.log_line.connect(self._log.appendPlainText)
        w.signals.progress.connect(self._progress.setValue)
        w.signals.result.connect(self._on_install_done)
        w.signals.cancelled.connect(self._on_op_cancelled)
        w.signals.error.connect(self._on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_install_done(self, results: List[InstallResult]):
        from core.timeline import record
        count = sum(bool(r.success) for r in results)
        failed = sum(not r.success and not r.pending_restart for r in results)
        record(getattr(self.app, "app_data_dir", None), "updates", "install_failed" if failed else "install_complete", f"Windows Update: {count}/{len(results)} installed", {"installed": count, "attempted": len(results), "failed": failed, "pending_restart": any(r.pending_restart for r in results)}, "error" if failed else "info")
        self._op_worker = None
        self._installing = False
        self._empty_state.action_button.setEnabled(True)
        self._refresh_btn.setEnabled(True)
        self._progress.hide()
        installed = sum(1 for r in results if r.success)
        self._sync_install_button()
        pending = sum(r.pending_restart for r in results)
        restart_note = f" Restart required to finish {pending} update(s)" if pending else ""
        self._status_lbl.setText(f"{installed}/{len(results)} installed." + restart_note)
        _maybe_toast(
            self.app, self._op_timer, "Windows Update finished",
            f"{installed}/{len(results)} update(s) installed." + restart_note,
        )

        if self.app is not None:
            from modules.updates.history_writer import append_run
            append_run(self.app.app_data_dir, freed_bytes=0, updates_installed=installed,
                       winget_count=0, pending_restart=pending)

        try:
            self._reboot_row.setVisible(bool(pending) or is_reboot_pending())
        except Exception:
            logger.warning("Ignored Exception", exc_info=True)

        if self.app and self.app.config.get("updates.verify_after_update", True) and results:
            self._verify_after(results)
        else:
            self._do_refresh()

    def _verify_after(self, results: List[InstallResult]) -> None:
        include_hidden = self._chk_hidden.isChecked()
        patterns = self._patterns()
        include_drivers = self.app.config.get("updates.wu_include_drivers", False) if self.app else False

        def _fetch(worker):
            held: List[WindowsUpdate] = []
            excluded: List[WindowsUpdate] = []
            updates = fetch_pending_updates(
                include_hidden=include_hidden, patterns=patterns, include_drivers=include_drivers,
                held_out=held, excluded_out=excluded,
            )
            return {"updates": updates, "held": held, "excluded": excluded}

        w = COMWorker(_fetch)
        _start_scan(self, w, lambda after: self._on_verify_done(results, after))

    def _on_verify_done(self, results: List[InstallResult], payload) -> None:
        if not _widget_valid(self._table) or not _widget_valid(self._status_lbl):
            return
        after_updates, held = split_scan(payload)
        self._scan_status.record(len(after_updates) + len(held))
        self._excluded = payload.get("excluded", []) if isinstance(payload, dict) else []
        self._excluded_offers.set_offers([(u.title, u.kb) for u in self._excluded], self._patterns())
        self._held = held
        waiting = {(r.kb, r.title) for r in results if r.pending_restart}
        failed = {(r.kb, r.title) for r in results if r.result_code in (0, 1, 3, 4, 5)}
        for update in after_updates:
            if (update.kb, update.title) in failed:
                update.pending_restart = False
            elif (update.kb, update.title) in waiting:
                # The install result is newer evidence than a lagging scan.
                update.pending_restart = True
        present = {(u.kb, u.title) for u in after_updates}
        previous = {(u.kb, u.title): u for u in self._updates}
        for result in results:
            key = (result.kb, result.title)
            if key in waiting and key not in present:
                old = previous.get(key)
                retained = (replace(old, identity=None, pending_restart=True) if old else
                            WindowsUpdate(result.kb, result.title, "", 0, "",
                                          pending_restart=True))
                after_updates.append(retained)
                present.add(key)
        still_pending_titles = {u.title for u in after_updates}
        verify_map = {}
        for r in results:
            key = r.kb or r.title
            if r.result_code in (0, 1, 3, 4, 5):
                verify_map[key] = f"FAILED — {r.message}"
            elif r.pending_restart:
                verify_map[key] = "Installed -- restart to finish"
            elif not r.success:
                verify_map[key] = f"FAILED — {r.message}"
            elif r.title in still_pending_titles:
                verify_map[key] = "UNCHANGED — still pending"
            else:
                verify_map[key] = "OK — CONFIRMED"
        self._updates = after_updates
        self._render_table(verify_map)
        self._status_lbl.setText("Verified — " + wu_status_text(after_updates, held))
        self._sync_install_button()

    def _do_hide(self) -> None:
        targets = self._selected_updates_all()
        if not targets or self.app is None:
            return
        unhide = all(u.is_hidden for u in targets)
        verb = "Unhide" if unhide else "Hide"
        extra = ("They will be offered again on the next scan."
                 if unhide else "They won't be offered again unless \"Show hidden updates\" is checked.")
        reply = QMessageBox.question(
            self, f"{verb} Updates",
            f"{verb} {len(targets)} update(s)? {extra}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        def _run(worker):
            done = 0
            for u in targets:
                try:
                    (unhide_update if unhide else hide_update)(u)
                    done += 1
                except Exception as e:
                    worker.signals.log_line.emit(f"Could not {verb.lower()} {u.title}: {e}")
            return done

        w = COMWorker(_run)
        w.signals.log_line.connect(self._log.appendPlainText)
        w.signals.result.connect(lambda _n: self._do_refresh())
        w.signals.error.connect(self._on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _do_restart(self) -> None:
        if (getattr(self, "_installing", False) or getattr(self, "_downloading", False)
                or getattr(self, "_scan_worker", None) is not None):
            self._status_lbl.setText("Finish the current update operation before restarting.")
            return
        reply = QMessageBox.warning(
            self, "Restart now",
            "Restart this PC in 60 seconds so the pending update can finish?\n\n"
            "Save open work first. To cancel, run 'shutdown /a' from a command prompt.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            subprocess.Popen(
                ["shutdown", "/r", "/t", "60", "/c",
                 "Windows Client Tool: restarting to finish Windows updates"],
                creationflags=subprocess.CREATE_NO_WINDOW)
        except OSError as exc:
            self._error_banner.set_error(f"Could not schedule the restart: {exc}")
            return
        self._status_lbl.setText("Restart scheduled in 60 seconds. Run 'shutdown /a' to cancel.")
        from core.timeline import record
        record(getattr(self.app, "app_data_dir", None), "updates", "reboot_requested",
               "Restart scheduled in 60 seconds to finish updates", {})

    def _do_add_blocklist(self) -> None:
        rows = sorted({i.row() for i in self._table.selectedIndexes()})
        if not rows or self.app is None or rows[0] >= len(self._updates):
            return
        u = self._updates[rows[0]]
        pattern = u.kb if u.kb and u.kb != "N/A" else u.title
        add_pattern(self.app, pattern)
        self._status_lbl.setText(f"Blocked: {pattern}")
        self._do_refresh()

    def _do_details(self) -> None:
        rows = {i.row() for i in self._table.selectedIndexes()}
        if len(rows) != 1:
            return
        row = next(iter(rows))
        if not 0 <= row < len(self._updates):
            return
        from .wu_details_dialog import WindowsUpdateDetailsDialog
        WindowsUpdateDetailsDialog(self._updates[row], self).exec()

    def _do_history(self) -> None:
        self._history_btn.setEnabled(False)
        self._log.appendPlainText("Fetching Windows Update history.")

        def _run(worker):
            from modules.updates.patch_status import read_history
            from modules.updates.windows_updater import installed_uninstall_map
            entries, reason = read_history(limit=2000, operations=(1, 2))
            installed = installed_uninstall_map() if entries is not None else None
            return entries, reason, installed

        def _received(payload):
            entries, reason, installed = payload
            self._history_btn.setEnabled(True)
            if entries is None:
                self._log.appendPlainText(f"Error: {reason}")
                return
            self._log.appendPlainText(f"{len(entries)} history entries read.")
            from .history_dialog import UpdateHistoryDialog
            if installed is None:
                self._log.appendPlainText(
                    "Could not read which updates are installed now; "
                    "Uninstall is offered on the history alone.")
            dialog = UpdateHistoryDialog(entries, self, installed=installed)
            dialog.exec()
            kbs = list(getattr(dialog, "uninstall_kbs", []) or [])
            if not kbs and getattr(dialog, "uninstall_kb", ""):
                kbs = [dialog.uninstall_kb]
            if kbs:
                self._do_uninstall_many(kbs)

        def _failed(message):
            self._history_btn.setEnabled(True)
            self._log.appendPlainText(f"Error: {message}")

        w = COMWorker(_run)
        w.signals.result.connect(_received)
        w.signals.error.connect(_failed)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _do_uninstall(self, kb: str) -> None:
        self._do_uninstall_many([kb])

    def _do_uninstall_many(self, kbs) -> None:
        """Remove installed KBs, after the history dialog's confirmation."""
        kbs = [kb for kb in kbs if kb]
        if self.app is None or getattr(self, "_installing", False) or not kbs:
            return
        app = self.app
        from core.timeline import record
        record(getattr(app, "app_data_dir", None), "updates", "uninstall_start",
               f"Uninstalling {len(kbs)} Windows update(s)",
               {"kbs": kbs})
        self._installing = True
        self._install_btn.setEnabled(False)
        self._install_visible_btn.setEnabled(False)
        self._refresh_btn.setEnabled(False)
        self._log.appendPlainText(f"Uninstalling {len(kbs)} update(s)...")

        @maintenance_worker("Updates uninstall")
        def _run(worker):
            from modules.updates.activity_ledger import record_wu_uninstall_activity
            from modules.updates.windows_updater import uninstall_updates
            if app.config.get("updates.restore_point_before_install", True):
                from core.system_restore import create_restore_point
                worker.signals.log_line.emit(
                    "Creating a System Restore point before uninstalling...")
                ok, _out = create_restore_point(
                    f"Windows Client Tool - before uninstalling {len(kbs)} update(s)")
                if not ok:
                    raise RuntimeError(
                        "Nothing was uninstalled: the System Restore point could not be "
                        "created (System Restore off or blocked by policy?).")
                worker.signals.log_line.emit("Restore point created.")
            return uninstall_updates(
                kbs,
                output_cb=lambda line: worker.signals.log_line.emit(line),
                is_cancelled=lambda: worker.is_cancelled,
                result_cb=lambda result: record_wu_uninstall_activity(
                    app, result, "manual", worker.signals.log_line.emit),
            )

        def _done(results):
            self._installing = False
            self._refresh_btn.setEnabled(True)
            self._sync_install_button()
            successful = [r for r in results if r.success]
            failed = [r for r in results if not r.success]
            restart = any(r.reboot_required for r in results)
            note = " A restart is required to finish." if restart else ""
            text = f"{len(successful)}/{len(results)} uninstalled.{note}"
            self._status_lbl.setText(text)
            self._log.appendPlainText(text)
            for r in failed:
                self._log.appendPlainText(f"  {r.kb}: {r.message}")
            from core.timeline import record
            for result in results:
                record(getattr(app, "app_data_dir", None), "updates",
                       "update_uninstalled" if result.success else "uninstall_failed",
                       f"{result.message}: {result.kb}", {"kb": result.kb,
                       "result_code": result.result_code},
                       "info" if result.success else "error")
            details = ""
            if failed:
                details = "\n\n" + "\n".join(
                    f"{r.kb}: {r.message}" for r in failed[:8])
            QMessageBox.information(
                self, "Uninstall updates",
                text + details)
            if successful:
                self._do_refresh()

        w = COMWorker(_run)
        w.signals.log_line.connect(self._log.appendPlainText)
        w.signals.result.connect(_done)
        w.signals.cancelled.connect(self._on_op_cancelled)
        w.signals.error.connect(self._on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)
    def _do_open_settings(self) -> None:
        try:
            subprocess.Popen(["explorer.exe", "ms-settings:windowsupdate"])
        except Exception as e:
            self._error_banner.set_error(f"Could not open Settings: {e}")

    def _cancel_all(self) -> None:
        self._scan_worker = None
        self._op_worker = None
        retire(self._workers)


# ---------------------------------------------------------------------------
# Tab 5 — Settings (blocklist, general options, scheduled maintenance)
# ---------------------------------------------------------------------------

class _UpdateSettingsTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.app = None
        self._setup_ui()

    def set_app(self, app) -> None:
        self.app = app
        self._load()

    def _setup_ui(self):
        outer = QVBoxLayout(self)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        layout = QVBoxLayout(inner)

        layout.addWidget(self._build_general_box())
        layout.addWidget(self._build_owner_box())
        layout.addWidget(self._build_policy_box())
        layout.addWidget(self._build_pause_box())
        layout.addWidget(self._build_health_box())
        layout.addWidget(self._build_block_box())
        layout.addWidget(self._build_sched_box())
        layout.addWidget(self._build_legacy_box())

        layout.addStretch()
        scroll.setWidget(inner)
        outer.addWidget(scroll)

    def _build_general_box(self) -> QGroupBox:
        general_box = QGroupBox("General")
        general_lay = QVBoxLayout(general_box)
        self._chk_verify = QCheckBox("Verify versions after updating and report confirmed/unchanged")
        self._chk_restore = QCheckBox("Create a System Restore point before installing Windows updates")
        self._chk_restore_apps = QCheckBox(
            "Create a System Restore point before app and Store update batches")
        self._chk_restore_apps.setToolTip(
            "Off by default. winget and the Store provide no rollback; enabling this "
            "asks Windows for a checkpoint before each batch and refuses the batch if "
            "the checkpoint cannot be created.")
        self._chk_drivers = QCheckBox("Include driver updates from Windows Update")
        self._chk_allow_feature = QCheckBox(
            "Let Run All and unattended runs install feature upgrades (Windows 11 versions)")
        self._chk_allow_optional = QCheckBox(
            "Let Run All and unattended runs install optional updates (previews, .NET)")
        self._chk_allow_drivers = QCheckBox(
            "Let Run All and unattended runs install driver updates (not recommended)")
        self._chk_allow_drivers.setToolTip(
            "Off by default. Driver offers are approved per device in Driver "
            "Manager instead; this opts automated runs into installing them anyway.")
        general_lay.addWidget(self._chk_verify)
        general_lay.addWidget(self._chk_restore)
        general_lay.addWidget(self._chk_restore_apps)
        general_lay.addWidget(self._chk_drivers)
        general_lay.addWidget(self._chk_allow_feature)
        general_lay.addWidget(self._chk_allow_optional)
        general_lay.addWidget(self._chk_allow_drivers)
        stale_row = QHBoxLayout()
        stale_label = QLabel("Flag results as stale after")
        self._stale_hours = QSpinBox()
        self._stale_hours.setRange(1, 8760)
        self._stale_hours.setSuffix(" hours")
        self._stale_hours.setValue(4)
        stale_label.setBuddy(self._stale_hours)
        stale_row.addWidget(stale_label)
        stale_row.addWidget(self._stale_hours)
        stale_row.addStretch()
        general_lay.addLayout(stale_row)
        self._stale_hours.valueChanged.connect(lambda value: self._set_cfg("updates.stale_hours", value))
        self._chk_verify.toggled.connect(lambda v: self._set_cfg("updates.verify_after_update", v))
        self._chk_restore.toggled.connect(lambda v: self._set_cfg("updates.restore_point_before_install", v))
        self._chk_restore_apps.toggled.connect(
            lambda v: self._set_cfg("updates.restore_point_before_app_updates", v))
        self._chk_drivers.toggled.connect(lambda v: self._set_cfg("updates.wu_include_drivers", v))
        self._chk_allow_feature.toggled.connect(
            lambda v: self._set_cfg("updates.allow_feature_updates", v))
        self._chk_allow_optional.toggled.connect(
            lambda v: self._set_cfg("updates.allow_optional_updates", v))
        self._chk_allow_drivers.toggled.connect(
            lambda v: self._set_cfg("updates.allow_auto_drivers", v))
        return general_box

    def _build_owner_box(self) -> QGroupBox:
        owner_box = QGroupBox("Update source & ownership")
        owner_lay = QVBoxLayout(owner_box)
        owner_desc = QLabel(
            "Where these updates come from: a WSUS server, Windows Update for "
            "Business policy, or an MDM enrollment. A key that cannot be read is "
            "reported, never treated as unmanaged."
        )
        owner_desc.setWordWrap(True)
        self._owner_table = QTableWidget(0, 3)
        self._owner_table.setHorizontalHeaderLabels(["Item", "Value", "Source"])
        self._owner_table.horizontalHeader().setStretchLastSection(False)
        for col in range(3):
            self._owner_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
        self._owner_table.setColumnWidth(0, 180)
        self._owner_table.setColumnWidth(1, 240)
        self._owner_table.setColumnWidth(2, 160)
        self._owner_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._owner_table.setMaximumHeight(220)
        apply_table_style(self._owner_table)
        owner_row = QHBoxLayout()
        self._owner_refresh_btn = QPushButton("Refresh ownership")
        self._owner_refresh_btn.clicked.connect(self._load_ownership)
        owner_row.addWidget(self._owner_refresh_btn)
        owner_row.addStretch()
        owner_lay.addWidget(owner_desc)
        owner_lay.addWidget(self._owner_table)
        owner_lay.addLayout(owner_row)
        return owner_box

    def _build_policy_box(self) -> QGroupBox:
        policy_box = QGroupBox("Windows Update policy (deferrals, pause, deadlines)")
        policy_lay = QVBoxLayout(policy_box)
        policy_desc = QLabel(
            "Read from the local policy, MDM and Windows Update settings keys. "
            "Every row says where its value comes from; a refused key is reported, "
            "never shown as 'not configured'."
        )
        policy_desc.setWordWrap(True)
        self._policy_table = QTableWidget(0, 3)
        self._policy_table.setHorizontalHeaderLabels(["Setting", "Effective value", "Source"])
        self._policy_table.horizontalHeader().setStretchLastSection(False)
        for col in range(3):
            self._policy_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
        self._policy_table.setColumnWidth(0, 200)
        self._policy_table.setColumnWidth(1, 220)
        self._policy_table.setColumnWidth(2, 160)
        self._policy_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._policy_table.setMaximumHeight(240)
        apply_table_style(self._policy_table)
        policy_row = QHBoxLayout()
        self._policy_refresh_btn = QPushButton("Refresh policy")
        self._policy_refresh_btn.clicked.connect(self._load_policy)
        policy_row.addWidget(self._policy_refresh_btn)
        policy_row.addStretch()

        # Local power-user policy controls (writes HKLM\...\Policies\WindowsUpdate)
        ctrl_row = QHBoxLayout()
        self._exclude_drivers_chk = QCheckBox("Exclude driver updates from Windows quality updates")
        self._exclude_drivers_chk.setToolTip(
            "Sets ExcludeWUDriversInQualityUpdate=1 in local policy so Windows Update "
            "does not overwrite manually installed GPU/audio/chipset drivers."
        )
        self._exclude_drivers_chk.clicked.connect(self._on_toggle_exclude_drivers)
        ctrl_row.addWidget(self._exclude_drivers_chk)
        ctrl_row.addStretch()

        pin_row = QHBoxLayout()
        pin_row.addWidget(QLabel("Pin target release:"))
        self._target_release_edit = QLineEdit()
        self._target_release_edit.setPlaceholderText("e.g. 25H2 or 26H2")
        self._target_release_edit.setMaximumWidth(140)
        self._target_release_apply_btn = QPushButton("Pin release")
        self._target_release_apply_btn.setToolTip(
            "Sets TargetReleaseVersionInfo in local policy to stay on this feature release."
        )
        self._target_release_apply_btn.clicked.connect(self._on_apply_target_release)
        self._target_release_clear_btn = QPushButton("Clear pin")
        self._target_release_clear_btn.clicked.connect(self._on_clear_target_release)
        pin_row.addWidget(self._target_release_edit)
        pin_row.addWidget(self._target_release_apply_btn)
        pin_row.addWidget(self._target_release_clear_btn)
        pin_row.addStretch()

        policy_lay.addWidget(policy_desc)
        policy_lay.addWidget(self._policy_table)
        policy_lay.addLayout(policy_row)
        policy_lay.addLayout(ctrl_row)
        policy_lay.addLayout(pin_row)
        return policy_box

    def _build_pause_box(self) -> QGroupBox:
        pause_box = QGroupBox("Pause Windows Update")
        pause_lay = QVBoxLayout(pause_box)
        pause_desc = QLabel(
            "Writes the same UX pause values Windows Settings uses. Pausing is "
            "reversible with Resume; Windows enforces a 35-day maximum. It needs "
            "administrator rights.")
        pause_desc.setWordWrap(True)
        self._pause_status = QLabel("")
        self._pause_status.setWordWrap(True)
        pause_row = QHBoxLayout()
        pause_row.addWidget(QLabel("Pause for"))
        self._pause_days = QSpinBox()
        self._pause_days.setRange(1, 35)
        self._pause_days.setSuffix(" days")
        self._pause_days.setValue(7)
        self._pause_btn = QPushButton("Pause updates")
        self._resume_btn = QPushButton("Resume updates")
        self._pause_btn.clicked.connect(self._do_pause)
        self._resume_btn.clicked.connect(self._do_resume)
        pause_row.addWidget(self._pause_days)
        pause_row.addWidget(self._pause_btn)
        pause_row.addWidget(self._resume_btn)
        pause_row.addStretch()
        pause_lay.addWidget(pause_desc)
        pause_lay.addWidget(self._pause_status)
        pause_lay.addLayout(pause_row)
        return pause_box

    def _build_health_box(self) -> QGroupBox:
        health_box = QGroupBox("Windows Update services")
        health_lay = QVBoxLayout(health_box)
        health_desc = QLabel(
            "Read-only state of the services a Windows Update scan or install "
            "depends on. A stopped service, or a refusal to read one, is listed "
            "with its reason.")
        health_desc.setWordWrap(True)
        self._wu_health_table = QTableWidget(0, 4)
        self._wu_health_table.setHorizontalHeaderLabels(
            ["Service", "State", "Start type", "Detail"])
        for c in range(4):
            self._wu_health_table.horizontalHeader().setSectionResizeMode(
                c, QHeaderView.ResizeMode.Interactive)
        self._wu_health_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._wu_health_table.setMaximumHeight(190)
        apply_table_style(self._wu_health_table)
        self._wu_health_refresh_btn = QPushButton("Refresh services")
        self._wu_health_refresh_btn.clicked.connect(self._refresh_wu_health)
        self._wu_health_start_btn = QPushButton("Start faulted services")
        self._wu_health_start_btn.setToolTip(
            "Starts any Automatic Windows Update service that is currently stopped."
        )
        self._wu_health_start_btn.clicked.connect(self._start_faulted_services)
        self._wu_health_start_btn.setEnabled(False)
        self._wu_repair_cache_btn = QPushButton("Repair WU cache…")
        self._wu_repair_cache_btn.setToolTip(
            "Stops WU services, renames SoftwareDistribution and catroot2 to timestamped "
            ".bak backups (reversible), and restarts services to fix stuck updates."
        )
        self._wu_repair_cache_btn.clicked.connect(self._repair_wu_cache)
        health_row = QHBoxLayout()
        health_row.addWidget(self._wu_health_refresh_btn)
        health_row.addWidget(self._wu_health_start_btn)
        health_row.addWidget(self._wu_repair_cache_btn)
        health_row.addStretch()
        health_lay.addWidget(health_desc)
        health_lay.addWidget(self._wu_health_table)
        health_lay.addLayout(health_row)
        return health_box

    def _build_block_box(self) -> QGroupBox:
        block_box = QGroupBox("Blocklist")
        block_lay = QVBoxLayout(block_box)
        block_desc = QLabel(
            "Exclude a winget package id (e.g. Microsoft.Teams) or text from a "
            "Windows Update title (e.g. Radeon). '*' works as a wildcard. Matching packages "
            "and updates appear under Excluded offers and are not installed until the exclusion expires."
        )
        block_desc.setWordWrap(True)
        block_lay.addWidget(block_desc)
        self._exclusions_editor = ExclusionsEditor()
        block_lay.addWidget(self._exclusions_editor)
        return block_box

    def _build_sched_box(self) -> QGroupBox:
        sched_box = QGroupBox("Scheduled Unattended Maintenance")
        sched_lay = QVBoxLayout(sched_box)
        sched_desc = QLabel(
            "Creates a Task Scheduler entry that runs this app headlessly (--unattended) "
            "with the checked stages, on a recurring schedule."
        )
        sched_desc.setWordWrap(True)
        sched_lay.addWidget(sched_desc)

        stages_row = QHBoxLayout()
        self._sched_wu = QCheckBox("Windows Update")
        self._sched_winget = QCheckBox("winget")
        self._sched_store = QCheckBox("Microsoft Store")
        self._sched_cleanup = QCheckBox("Cleanup (safe)")
        self._sched_dism = QCheckBox("DISM WinSxS")
        for c in (self._sched_wu, self._sched_winget, self._sched_store, self._sched_cleanup, self._sched_dism):
            stages_row.addWidget(c)
        stages_row.addStretch()
        sched_lay.addLayout(stages_row)

        interval_row = QHBoxLayout()
        interval_row.addWidget(QLabel("Every"))
        self._sched_days = QSpinBox()
        self._sched_days.setRange(1, 90)
        self._sched_days.setValue(7)
        interval_row.addWidget(self._sched_days)
        interval_row.addWidget(QLabel("day(s) at"))
        self._sched_time = QTimeEdit(QTime(3, 0))
        interval_row.addWidget(self._sched_time)
        interval_row.addStretch()
        sched_lay.addLayout(interval_row)

        sched_btn_row = QHBoxLayout()
        self._sched_save_btn = QPushButton("Create / Update Task")
        self._sched_remove_btn = QPushButton("Remove Task")
        self._sched_run_btn = QPushButton("Run Now")
        self._sched_health_refresh_btn = QPushButton("Refresh Task Health")
        self._sched_save_btn.clicked.connect(self._save_schedule)
        self._sched_remove_btn.clicked.connect(self._remove_schedule)
        self._sched_run_btn.clicked.connect(self._run_schedule_now)
        self._sched_health_refresh_btn.clicked.connect(self._refresh_task_health)
        sched_btn_row.addWidget(self._sched_save_btn)
        sched_btn_row.addWidget(self._sched_remove_btn)
        sched_btn_row.addWidget(self._sched_run_btn)
        sched_btn_row.addWidget(self._sched_health_refresh_btn)
        sched_btn_row.addStretch()
        sched_lay.addLayout(sched_btn_row)
        self._sched_status_lbl = QLabel("")
        sched_lay.addWidget(self._sched_status_lbl)
        self._task_health_lbl = QLabel("Task health: not checked yet.")
        self._task_health_lbl.setWordWrap(True)
        sched_lay.addWidget(self._task_health_lbl)
        self._task_copy_lbl = QLabel("")
        self._task_copy_lbl.setWordWrap(True)
        sched_lay.addWidget(self._task_copy_lbl)
        self._task_copy_btn = QPushButton("Update task to this copy")
        self._task_copy_btn.hide()
        self._task_copy_btn.clicked.connect(self._save_schedule)
        sched_lay.addWidget(self._task_copy_btn)
        self._latest_report_lbl = QLabel("")
        self._latest_report_lbl.linkActivated.connect(lambda link: QDesktopServices.openUrl(QUrl(link)))
        sched_lay.addWidget(self._latest_report_lbl)
        return sched_box

    def _build_legacy_box(self) -> QGroupBox:
        legacy_box = QGroupBox("Quick winget Auto-Update (legacy)")
        legacy_lay = QVBoxLayout(legacy_box)
        legacy_desc = QLabel("A simpler task that silently runs 'winget upgrade --all' on a schedule.")
        legacy_desc.setWordWrap(True)
        legacy_lay.addWidget(legacy_desc)
        legacy_row = QHBoxLayout()
        legacy_row.addWidget(QLabel("Time:"))
        self._legacy_time = QTimeEdit(QTime(9, 0))
        legacy_row.addWidget(self._legacy_time)
        legacy_row.addWidget(QLabel("Frequency:"))
        self._legacy_freq = QComboBox()
        self._legacy_freq.addItems(["Daily", "Weekly"])
        legacy_row.addWidget(self._legacy_freq)
        legacy_row.addStretch()
        legacy_lay.addLayout(legacy_row)
        legacy_btn_row = QHBoxLayout()
        self._legacy_save_btn = QPushButton("Save")
        self._legacy_remove_btn = QPushButton("Remove")
        self._legacy_save_btn.clicked.connect(self._save_legacy)
        self._legacy_remove_btn.clicked.connect(self._remove_legacy)
        legacy_btn_row.addWidget(self._legacy_save_btn)
        legacy_btn_row.addWidget(self._legacy_remove_btn)
        legacy_btn_row.addStretch()
        legacy_lay.addLayout(legacy_btn_row)
        self._legacy_status_lbl = QLabel("")
        legacy_lay.addWidget(self._legacy_status_lbl)
        return legacy_box

    def _set_cfg(self, key: str, value) -> None:
        if self.app is not None:
            self.app.config.set(key, value)
            # Explicit flush (not just the debounced autosave) — these settings
            # can be read moments later by a separate --unattended process
            # (via "Run Now" or the scheduled task itself), which loads
            # config.json fresh from disk and would otherwise race the
            # in-process autosave timer.
            self.app.config.save()

    def _load(self) -> None:
        if self.app is None:
            return
        self._stale_hours.blockSignals(True)
        self._stale_hours.setValue(self.app.config.get("updates.stale_hours", 4))
        self._stale_hours.blockSignals(False)
        for chk, key, default in (
            (self._chk_verify, "updates.verify_after_update", True),
            (self._chk_restore, "updates.restore_point_before_install", True),
            (self._chk_restore_apps, "updates.restore_point_before_app_updates", False),
            (self._chk_drivers, "updates.wu_include_drivers", False),
            (self._chk_allow_feature, "updates.allow_feature_updates", False),
            (self._chk_allow_optional, "updates.allow_optional_updates", False),
            (self._chk_allow_drivers, "updates.allow_auto_drivers", False),
        ):
            chk.blockSignals(True)
            chk.setChecked(self.app.config.get(key, default))
            chk.blockSignals(False)

        self._exclusions_editor.load(self.app)

        stages = set(self.app.config.get("updates.unattended_stages", ["wu", "winget", "cleanup"]))
        self._sched_wu.setChecked("wu" in stages)
        self._sched_winget.setChecked("winget" in stages)
        self._sched_store.setChecked("store" in stages)
        self._sched_cleanup.setChecked("cleanup" in stages)
        self._sched_dism.setChecked("dism" in stages)
        self._sched_days.setValue(int(self.app.config.get("updates.unattended_interval_days", 7)))
        time_str = self.app.config.get("updates.unattended_time", "03:00")
        try:
            h, m = (int(x) for x in time_str.split(":"))
            self._sched_time.setTime(QTime(h, m))
        except Exception:
            logger.warning("Ignored bad saved unattended time %r", time_str)

        self._refresh_task_health()
        self._load_ownership()
        self._load_policy()
        self._refresh_pause_label()
        self._refresh_wu_health()

    def _refresh_pause_label(self) -> None:
        from modules.updates.update_pause import read_pause
        expiry, reason = read_pause()
        if reason:
            self._pause_status.setText(reason)
        elif expiry:
            self._pause_status.setText(f"Updates are paused until {expiry}.")
        else:
            self._pause_status.setText("Updates are not paused by these settings.")

    def _refresh_wu_health(self) -> None:
        from modules.updates.wu_health import problems, read_all
        rows = read_all()
        self._wu_health_rows = rows
        fault_names = {r["service"] for r in problems(rows)}
        startable = [
            r for r in rows
            if r["service"] in fault_names
            and not r.get("error")
            and r.get("start_type") != "Disabled"
            and r.get("state") != "Running"
        ]
        if hasattr(self, "_wu_health_start_btn"):
            self._wu_health_start_btn.setEnabled(bool(startable) and is_admin())
        self._wu_health_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            is_fault = row["service"] in fault_names
            if row.get("error"):
                detail = row["error"]
            elif row["state"] == "Running":
                detail = "Running"
            elif row.get("start_type") == "Manual":
                detail = "Idle (demand-start)"
            elif row.get("start_type") == "Disabled":
                detail = "Disabled — Windows Update may fail"
            else:
                detail = "Stopped (expected running)"
            values = [row["label"], row["state"], row["start_type"], detail]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if is_fault:
                    item.setForeground(QColor(semantic("warning")))
                self._wu_health_table.setItem(row_index, col, item)

    def _start_faulted_services(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Start Windows Update services",
                "Starting Windows services requires administrator rights.")
            return
        from modules.updates.wu_health import problems, start_service
        rows = getattr(self, "_wu_health_rows", [])
        targets = [
            r for r in problems(rows)
            if not r.get("error") and r.get("start_type") != "Disabled" and r.get("state") != "Running"
        ]
        if not targets:
            self._refresh_wu_health()
            return
        errors = []
        for row in targets:
            ok, msg = start_service(row["service"])
            if not ok:
                errors.append(msg)
        self._refresh_wu_health()
        if errors:
            QMessageBox.warning(self, "Start Windows Update services", "\n".join(errors))

    def _repair_wu_cache(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Repair Windows Update cache",
                "Resetting SoftwareDistribution and catroot2 requires administrator rights.")
            return
        reply = QMessageBox.question(
            self, "Repair Windows Update cache",
            "This will stop Windows Update services (wuauserv, bits, cryptsvc, msiserver), "
            "rename SoftwareDistribution and catroot2 to timestamped .bak backups, and "
            "restart the services.\n\nNo files are deleted; Windows rebuilds fresh caches "
            "on the next scan. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._wu_repair_cache_btn.setEnabled(False)
        self._wu_repair_cache_btn.setText("Repairing…")

        def _run(_worker):
            from modules.updates.wu_repair import reset_wu_cache
            return reset_wu_cache()

        def _done(result):
            if not _widget_valid(self._wu_repair_cache_btn):
                return
            self._wu_repair_cache_btn.setEnabled(True)
            self._wu_repair_cache_btn.setText("Repair WU cache…")
            self._refresh_wu_health()
            if result.ok:
                QMessageBox.information(self, "Repair Windows Update cache", result.summary)
            else:
                detail = "\n".join(result.errors[:6])
                QMessageBox.warning(
                    self, "Repair Windows Update cache",
                    f"{result.summary}\n\n{detail}" if detail else result.summary,
                )

        def _err(msg: str):
            if not _widget_valid(self._wu_repair_cache_btn):
                return
            self._wu_repair_cache_btn.setEnabled(True)
            self._wu_repair_cache_btn.setText("Repair WU cache…")
            QMessageBox.warning(self, "Repair Windows Update cache", msg)

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        def _cleanup(_w=w):
            if getattr(self, "_repair_worker", None) is _w:
                self._repair_worker = None
            if hasattr(self, "_workers") and _w in self._workers:
                self._workers.remove(_w)
        w.signals.finished.connect(_cleanup)
        if not hasattr(self, "_workers"):
            self._workers = []
        self._workers.append(w)
        self._repair_worker = w
        QThreadPool.globalInstance().start(w)

    def _cancel_all(self) -> None:
        from core.worker import retire
        workers = getattr(self, "_workers", None)
        if workers is not None:
            retire(workers)
        if getattr(self, "_repair_worker", None) is not None:
            retire([self._repair_worker])  # keeps it alive until its own finished
            self._repair_worker = None

    def _do_pause(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Pause Windows Update",
                "Pausing Windows Update needs administrator rights. Restart this "
                "app as administrator.")
            return
        days = self._pause_days.value()
        reply = QMessageBox.question(
            self, "Pause Windows Update",
            f"Pause feature and quality updates for {days} day(s)?\n\n"
            "Windows will not install updates until the pause expires or you "
            "press Resume. Security updates may still be delivered by policy.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        from modules.updates.update_pause import pause_updates
        ok, message = pause_updates(days)
        self._pause_status.setText(message)
        if not ok:
            QMessageBox.warning(self, "Pause Windows Update", message)
        self._load_policy()

    def _do_resume(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Resume Windows Update",
                "Changing the pause needs administrator rights. Restart this app "
                "as administrator.")
            return
        from modules.updates.update_pause import resume_updates
        ok, message = resume_updates()
        self._pause_status.setText(message)
        if not ok:
            QMessageBox.warning(self, "Resume Windows Update", message)
        self._load_policy()

    def _render_readonly_rows(self, table, rows) -> None:
        table.setRowCount(len(rows))
        for row, entry in enumerate(rows):
            table.setItem(row, 0, QTableWidgetItem(entry.label))
            value = QTableWidgetItem(entry.value)
            if entry.note:
                value.setToolTip(entry.note)
            table.setItem(row, 1, value)
            table.setItem(row, 2, QTableWidgetItem(entry.source or "—"))

    def _load_ownership(self) -> None:
        from modules.updates.update_ownership import read_ownership
        try:
            rows = read_ownership().rows
        except Exception as e:
            logger.warning("Could not read the update ownership", exc_info=True)
            self._owner_table.setRowCount(1)
            self._owner_table.setItem(0, 0, centered_item("Ownership read failed"))
            self._owner_table.setItem(0, 1, centered_item(str(e)))
            self._owner_table.setItem(0, 2, centered_item("unreadable"))
            return
        self._render_readonly_rows(self._owner_table, rows)

    def _load_policy(self) -> None:
        """Render the effective Windows Update policy with its provenance."""
        from modules.updates.update_policy import read_policy
        try:
            policy = read_policy()
            rows = policy.rows
        except Exception as e:
            logger.warning("Could not read the Windows Update policy", exc_info=True)
            self._policy_table.setRowCount(1)
            self._policy_table.setItem(0, 0, centered_item("Policy read failed"))
            self._policy_table.setItem(0, 1, centered_item(str(e)))
            self._policy_table.setItem(0, 2, centered_item("unreadable"))
            return
        self._render_readonly_rows(self._policy_table, rows)
        if hasattr(self, "_exclude_drivers_chk"):
            drv_row = next((r for r in rows if r.label == "Drivers in quality updates"), None)
            self._exclude_drivers_chk.setChecked(bool(drv_row and drv_row.value == "excluded"))
        if hasattr(self, "_target_release_edit"):
            self._target_release_edit.setText(policy.target_release or "")

    def _on_toggle_exclude_drivers(self, checked: bool) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Windows Update policy",
                "Changing local Windows Update policy requires administrator rights.")
            self._load_policy()
            return
        from modules.updates.update_policy import set_exclude_wu_drivers
        ok, msg = set_exclude_wu_drivers(bool(checked))
        if not ok:
            QMessageBox.warning(self, "Windows Update policy", msg)
        self._load_policy()

    def _on_apply_target_release(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Pin target release",
                "Changing local Windows Update policy requires administrator rights.")
            return
        version = self._target_release_edit.text().strip()
        if not version:
            QMessageBox.information(self, "Pin target release", "Enter a release such as 24H2, 25H2, or 26H2.")
            return
        from modules.updates.update_policy import set_target_release
        ok, msg = set_target_release(version)
        if not ok:
            QMessageBox.warning(self, "Pin target release", msg)
        self._load_policy()

    def _on_clear_target_release(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Clear target release",
                "Changing local Windows Update policy requires administrator rights.")
            return
        from modules.updates.update_policy import set_target_release
        ok, msg = set_target_release("")
        if not ok:
            QMessageBox.warning(self, "Clear target release", msg)
        self._load_policy()

    def _refresh_task_health(self) -> None:
        """Re-read the scheduled task's actual last-run outcome from
        `schtasks` and reflect it in `_task_health_lbl`. Cheap enough
        (~tens of ms, measured) to run synchronously on the UI thread, same
        as every other schtasks call already in this class."""
        from modules.updates.task_health import check_task_health, task_copy_mismatch, latest_report
        health = check_task_health(UNATTENDED_TASK_NAME)
        self._task_copy_btn.hide()
        self._task_copy_lbl.setText(f"Task executable: {health.exe_path or 'unreadable / not registered'}")
        if task_copy_mismatch(health, sys.executable):
            set_role(self._task_copy_lbl, "statusWarning")
            self._task_copy_lbl.setText(f"Warning: task runs another copy: {health.exe_path}\n"
                                       f"This copy: {sys.executable}")
            self._task_copy_btn.show()
        report = latest_report(self.app.app_data_dir) if self.app else None
        self._latest_report_lbl.setText(
            f'<a href="{html.escape(QUrl.fromLocalFile(report).toString(), quote=True)}">Latest maintenance report</a>'
            if report else "Latest maintenance report: none yet")

        if health.exists is None:
            set_role(self._task_health_lbl, "statusWarning")
            self._task_health_lbl.setText(
                f"Task health: could not be checked — {health.error}"
            )
            return
        if not health.exists:
            set_role(self._task_health_lbl, "statusInfo")
            self._task_health_lbl.setText(
                "Task health: no scheduled task exists yet — click Create / Update Task."
            )
            return

        state_text = (
            "Enabled" if health.enabled else "Disabled" if health.enabled is False else "unknown state"
        )
        if health.last_run:
            run_text = f"last ran {health.last_run} — {health.last_result_text or 'unknown result'}"
        else:
            run_text = "has never run"
        next_text = f"next run {health.next_run}" if health.next_run else "no next run scheduled"
        self._task_health_lbl.setText(f"Task health: {state_text}; {run_text}; {next_text}.")

        failed_last_run = (
            health.last_run is not None
            and health.last_result_code not in (None, 0)
        )
        if failed_last_run:
            set_role(self._task_health_lbl, "statusError")
        elif health.enabled is False:
            set_role(self._task_health_lbl, "statusWarning")
        else:
            set_role(self._task_health_lbl, "statusSuccess")

    def _selected_unattended_stages(self) -> List[str]:
        stages = []
        if self._sched_wu.isChecked():
            stages.append("wu")
        if self._sched_winget.isChecked():
            stages.append("winget")
        if self._sched_store.isChecked():
            stages.append("store")
        if self._sched_cleanup.isChecked():
            stages.append("cleanup")
        if self._sched_dism.isChecked():
            stages.append("dism")
        return stages

    def _save_schedule(self) -> None:
        if self.app is None:
            return
        stages = self._selected_unattended_stages()
        if not stages:
            self._sched_status_lbl.setText("Select at least one stage.")
            return
        days = self._sched_days.value()
        time_str = self._sched_time.time().toString("HH:mm")

        self.app.config.set("updates.unattended_stages", stages)
        self.app.config.set("updates.unattended_interval_days", days)
        self.app.config.set("updates.unattended_time", time_str)
        # Flush now, before we create/run the task below — schtasks may invoke
        # --unattended (a separate process reading config.json from disk)
        # well before the 2s autosave debounce would otherwise fire.
        self.app.config.save()

        if getattr(sys, "frozen", False):
            exe_cmd = f'"{sys.executable}"'
        else:
            script = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "main.py"))
            exe_cmd = f'"{sys.executable}" "{script}"'
        task_cmd = [
            "schtasks", "/create", "/f",
            "/tn", UNATTENDED_TASK_NAME,
            "/tr", f'{exe_cmd} --unattended --stages {",".join(stages)}',
            "/sc", "DAILY", "/mo", str(days),
            "/st", time_str, "/rl", "HIGHEST",
        ]
        try:
            result = subprocess.run(
                task_cmd, capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            if result.returncode == 0:
                self._sched_status_lbl.setText(f"Task saved — every {days} day(s) at {time_str}.")
            else:
                self._sched_status_lbl.setText(f"Error: {result.stderr.strip()}")
        except Exception as e:
            self._sched_status_lbl.setText(f"Error: {e}")
        self._refresh_task_health()

    def _remove_schedule(self) -> None:
        try:
            result = subprocess.run(
                ["schtasks", "/delete", "/f", "/tn", UNATTENDED_TASK_NAME],
                capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            self._sched_status_lbl.setText(
                "Task removed." if result.returncode == 0 else f"Error: {result.stderr.strip()}"
            )
        except Exception as e:
            self._sched_status_lbl.setText(f"Error: {e}")
        self._refresh_task_health()

    def _run_schedule_now(self) -> None:
        try:
            result = subprocess.run(
                ["schtasks", "/run", "/tn", UNATTENDED_TASK_NAME],
                capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            self._sched_status_lbl.setText(
                "Task started." if result.returncode == 0 else f"Error: {result.stderr.strip()}"
            )
        except Exception as e:
            self._sched_status_lbl.setText(f"Error: {e}")

    def _save_legacy(self) -> None:
        time_str = self._legacy_time.time().toString("HH:mm")
        freq = self._legacy_freq.currentText().upper()
        script = (
            "winget upgrade --all --silent "
            "--accept-source-agreements --accept-package-agreements"
        )
        cmd = [
            "schtasks", "/create", "/f",
            "/tn", LEGACY_TASK_NAME,
            "/tr", f'"{cmd_exe()}" /c "{script}"',
            "/sc", freq,
            "/st", time_str,
        ]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            self._legacy_status_lbl.setText(
                "Schedule saved." if result.returncode == 0 else f"Error: {result.stderr.strip()}"
            )
        except Exception as e:
            self._legacy_status_lbl.setText(f"Error: {e}")

    def _remove_legacy(self) -> None:
        cmd = ["schtasks", "/delete", "/f", "/tn", LEGACY_TASK_NAME]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            self._legacy_status_lbl.setText(
                "Schedule removed." if result.returncode == 0 else f"Error: {result.stderr.strip()}"
            )
        except Exception as e:
            self._legacy_status_lbl.setText(f"Error: {e}")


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
