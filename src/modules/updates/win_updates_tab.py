"""Updates > Windows Updates tab (WUA COM)."""
import subprocess
from dataclasses import replace
from typing import List, Optional

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel, QTableWidget,
    QHeaderView, QPlainTextEdit, QCheckBox,
    QComboBox,
    QProgressBar, QLineEdit, QMessageBox, QSplitter, QMenu, QApplication,
)
from PyQt6.QtCore import Qt, QThreadPool, QElapsedTimer
from PyQt6.QtGui import QColor


from ui.empty_state import EmptyState
from ui.table_style import apply_table_style
from .activity_ledger import record_wu_activity
from . import reboot_reconcile, run_checkpoint, scan_history, wu_categories
from core.worker import COMWorker, retire
from modules.updates.operation_guard import maintenance_worker
from core.windows_utils import is_reboot_pending
from core.blocklist import add_pattern, load_exclusions
from .exclusions_ui import ExcludedOffers
from core.events import (
    NAV_REQUEST_MODULE, NavRequestData,
)
from core.table_ui import centered_item, center_header, set_role
from core.widget_life import widget_is_valid
from modules.updates.csv_io import save_csv as _save_csv
from modules.updates.export_csv import wu_offers_to_csv
from modules.updates.windows_updater import (
    fetch_pending_updates, install_updates_iter, download_updates_iter, hide_update,
    unhide_update, order_for_install,
    WindowsUpdate, InstallResult, DownloadResult, size_text, severity_text, reboot_text,
    HELD_TEXT, wu_status_text, split_scan, update_status_text,
)
from ui.error_banner import ErrorBanner
import logging
from core.semantic_colors import chrome, semantic
logger = logging.getLogger(__name__)


_widget_valid = widget_is_valid

from modules.updates.updates_common import (
    _version_key, _ScanStatusLabel, _ScanChanges, _start_scan, _maybe_toast,
)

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
