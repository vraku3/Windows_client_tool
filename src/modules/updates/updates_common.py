"""Helpers shared by the Updates tabs: scan status, scan changes, scan start, toasts."""
import re
from typing import Optional

from PyQt6.QtWidgets import (
    QVBoxLayout, QLabel, QTableWidget, QHeaderView, QTableWidgetItem, QGroupBox,
)
from PyQt6.QtCore import QThreadPool, QElapsedTimer, QTimer
from PyQt6.QtGui import QColor


from ui.table_style import apply_table_style
from core.events import (
    NOTIFY_BALLOON, BalloonNotifyData,
)
from core.table_ui import set_role
from core.widget_life import widget_is_valid
from modules.updates.scan_timestamps import record_scan, load_timestamps, elapsed_text, is_stale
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
