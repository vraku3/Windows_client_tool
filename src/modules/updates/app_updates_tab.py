"""Updates > App Updates tab (winget)."""
from typing import List, Optional

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel, QTableWidget,
    QHeaderView, QPlainTextEdit, QComboBox,
    QProgressBar,
    QLineEdit, QSplitter, QMenu, QApplication,
)
from PyQt6.QtCore import Qt, QThreadPool, QElapsedTimer
from PyQt6.QtGui import QColor

from ui.app_facts import bind_row

from core.app_facts import AppFactsIndex
from ui.empty_state import EmptyState
from ui.table_style import apply_table_style
from .activity_ledger import record_winget_activity
from .activity_widget import ActivityWidget
from . import run_checkpoint, scan_history
from core.worker import Worker, retire
from modules.updates.operation_guard import maintenance_worker
from core.blocklist import add_pattern, add_exclusion, load_exclusions, is_blocked
from .exclusions_ui import ExcludedOffers
from core.table_ui import centered_item, center_header, set_role
from core.widget_life import widget_is_valid
from modules.updates.csv_io import save_csv as _save_csv
from modules.updates.export_csv import app_offers_to_csv
from modules.updates.winget_updater import (
    fetch_updates, install_update, show_package_details, AppUpdate, UpdateOutcome,
)
import logging
from core.semantic_colors import semantic
logger = logging.getLogger(__name__)


_widget_valid = widget_is_valid

from modules.updates.updates_common import (
    _version_key, _ScanStatusLabel, _ScanChanges, _start_scan, _maybe_toast,
)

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
