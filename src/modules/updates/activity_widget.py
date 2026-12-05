import logging

from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QComboBox, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout,
)

from core.semantic_colors import semantic
from .activity_ledger import entries_to_csv, load_activity
from .csv_io import save_csv

logger = logging.getLogger(__name__)


class ActivityWidget(QGroupBox):
    def __init__(self, parent=None, *, package=False):
        super().__init__("Package activity" if package else "Activity", parent)
        self.app = None
        self._package = package
        self._package_id = None
        self._entries = []
        self._show_all = False
        layout = QVBoxLayout(self)
        if not package:
            filters = QHBoxLayout()
            self._search = QLineEdit()
            self._search.setPlaceholderText("Search package name or ID…")
            self._search.setClearButtonEnabled(True)
            self._outcome = QComboBox()
            self._outcome.addItems(["All outcomes", "Success", "Failure", "Needs attention"])
            refresh = QPushButton("Refresh activity")
            filters.addWidget(self._search, 1)
            filters.addWidget(self._outcome)
            filters.addWidget(refresh)
            layout.addLayout(filters)
            self._search.textChanged.connect(self._render)
            self._outcome.currentIndexChanged.connect(self._render)
            refresh.clicked.connect(self.refresh)
        headers = ["Date", "Version change", "Outcome", "Context"]
        if not package:
            headers = ["Date", "Package", "Source", "Version change", "Outcome", "Context"]
        self._table = QTableWidget(0, len(headers))
        self._table.setHorizontalHeaderLabels(headers)
        self._table.setAlternatingRowColors(True)
        from core.table_ui import center_header
        center_header(self._table)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.horizontalHeader().setStretchLastSection(False)
        for col in range(len(headers)):
            self._table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
            self._table.setColumnWidth(col, 180 if col == 1 else 130)
        layout.addWidget(self._table)
        self._status = QLabel("Select a package to view activity." if package else "No package activity recorded.")
        self._status.setWordWrap(True)
        layout.addWidget(self._status)
        actions = QHBoxLayout()
        self._show_all_btn = QPushButton("Show all")
        self._show_all_btn.setVisible(False)
        self._show_all_btn.clicked.connect(self._toggle_show_all)
        self._export_btn = QPushButton("Export CSV")
        self._export_btn.setToolTip("Write the activity rows currently shown to a CSV file.")
        actions.addWidget(self._show_all_btn)
        actions.addStretch()
        actions.addWidget(self._export_btn)
        layout.addLayout(actions)
        self._export_btn.clicked.connect(self._export)

    def _toggle_show_all(self) -> None:
        self._show_all = not self._show_all
        self._render()

    def set_app(self, app):
        self.app = app
        self.refresh()

    def set_package(self, package_id):
        self._package_id = package_id
        self.refresh()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def refresh(self):
        self._entries = []
        if self.app is None or (self._package and not self._package_id):
            self._render()
            return
        try:
            self._entries = load_activity(self.app.app_data_dir, self._package_id if self._package else None,
                                          limit=10 if self._package else None)
        except OSError as exc:
            logger.warning("Could not load package activity", exc_info=True)
            self._render()
            self._status.setText(f"Could not load package activity: {exc}")
            return
        self._render()

    def _filtered_entries(self):
        if self._package:
            return list(self._entries)
        query = self._search.text().casefold().strip()
        selected = self._outcome.currentText()
        return [entry for entry in self._entries
                if query in f"{entry.get('name', '')} {entry.get('id', '')}".casefold()
                and (selected == "All outcomes"
                     or selected == "Success" and entry.get("outcome") == "UPDATED"
                     or selected == "Failure" and entry.get("outcome") in ("FAILED", "BLOCKED")
                     or selected == "Needs attention" and entry.get("outcome") in
                     ("UPDATED_UNVERIFIED", "NEEDS_USER", "DIFF_TECH"))]

    def _export(self) -> None:
        entries = self._filtered_entries()
        if not entries:
            self._status.setText("Nothing to export.")
            return
        path = save_csv(self, "Export update activity", "update-activity.csv",
                        entries_to_csv(entries))
        if path:
            self._status.setText(f"Exported {len(entries)} activity row(s) to {path}")

    def _render(self, *_args):
        all_entries = self._filtered_entries()
        total = len(all_entries)
        entries = all_entries if self._show_all else all_entries[:20]
        self._table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            outcome = str(entry.get("outcome", ""))
            change = f"{entry.get('version_before') or 'Unknown'} → {entry.get('version_after') or 'Unknown'}"
            values = [str(entry.get("ts", "")).replace("T", " "), change, outcome, entry.get("context", "")]
            if not self._package:
                values = [values[0], entry.get("name") or entry["id"], entry.get("source", ""), *values[1:]]
            meaning = ("success" if outcome == "UPDATED" else "error" if outcome in ("FAILED", "BLOCKED")
                       else "warning" if outcome in ("UPDATED_UNVERIFIED", "NEEDS_USER", "DIFF_TECH") else "info")
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(f"{entry['id']}\nOffered: {entry.get('version_offered') or 'Unknown'}\n{entry.get('detail', '')}")
                if column == (2 if self._package else 4):
                    item.setForeground(QColor(semantic(meaning)))
                self._table.setItem(row, column, item)
        if hasattr(self, "_show_all_btn"):
            self._show_all_btn.setVisible(total > 20)
            self._show_all_btn.setText("Show latest 20" if self._show_all else f"Show all ({total})")
        if self._package and not self._package_id:
            text = "Select a package to view activity."
        elif not entries:
            text = "No matching package activity recorded."
        elif total > len(entries):
            text = f"Showing {len(entries)} of {total} activities."
        else:
            text = f"Showing {len(entries)} activities."
        self._status.setText(text)
