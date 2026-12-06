
from modules.registry_explorer.help_widgets import (
    describe_control, describe_headers, describe_cell, explain_widget,
)
# src/modules/registry_explorer/registry_module.py
import datetime
import logging
import subprocess

from PyQt6.QtCore import QModelIndex, Qt, QThreadPool
from PyQt6.QtGui import QColor, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QLabel, QListWidget,
    QLineEdit, QListWidgetItem, QMenu, QMessageBox, QPushButton, QSplitter,
    QTableWidget, QTreeView, QVBoxLayout, QWidget,
)

from core.base_module import BaseModule
from ui.empty_state import EmptyState
from ui.table_style import apply_table_style
from core.module_groups import ModuleGroup
from core.semantic_colors import chrome, semantic
from core.table_ui import centered_item, fit_table, set_role
from core.worker import Worker
from core.offload import run_off_ui
from modules.registry_explorer import registry_acl, registry_scan
from modules.registry_explorer.registry_model import RegistryTreeModel

# Trustees that normally hold write access on a well-run machine. Anyone else
# showing up with a write-capable ACE is the actionable finding -- flagged,
# not just listed alongside the routine entries.
_EXPECTED_WRITERS = {
    "NT AUTHORITY\\SYSTEM", "BUILTIN\\ADMINISTRATORS", "CREATOR OWNER",
    "NT SERVICE\\TRUSTEDINSTALLER",
}

logger = logging.getLogger(__name__)

_QUICK_NAV = registry_scan.BOOKMARKS


class RegistryExplorerModule(BaseModule):
    name = "Registry Explorer"
    icon = "⚙️"
    description = "Read-only registry tree browser with search, quick-nav, and .reg export."
    requires_admin = False
    group = ModuleGroup.TOOLS

    def __init__(self):
        super().__init__()
        self._widget: QWidget | None = None
        self._model: RegistryTreeModel | None = None
        self._workers: list = []
        self._recent_keys = []

    def create_widget(self) -> QWidget:
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        # Toolbar
        tb = QHBoxLayout()
        tb.setContentsMargins(0, 0, 0, 0)

        self._path_bar = QLineEdit()
        describe_control(self._path_bar, '_path_bar')
        self._path_bar.setPlaceholderText("Key path (e.g. HKEY_LOCAL_MACHINE\\SOFTWARE)")
        self._path_bar.returnPressed.connect(self._nav_to_path)
        tb.addWidget(self._path_bar, stretch=1)

        nav_btn = QPushButton("Go")
        describe_control(nav_btn, 'nav_btn')
        nav_btn.clicked.connect(self._nav_to_path)
        tb.addWidget(nav_btn)

        # Quick-nav dropdown
        quick_btn = QPushButton("Bookmarks ▾")
        describe_control(quick_btn, 'quick_btn')
        quick_menu = QMenu(quick_btn)
        for label, path in _QUICK_NAV.items():
            describe_control(quick_menu.addAction(label, lambda p=path: self._path_bar.setText(p) or self._nav_to_path()))
        quick_btn.setMenu(quick_menu)
        tb.addWidget(quick_btn)
        self._recent_button = QPushButton("Recent keys")
        self._recent_button.setToolTip("Reopen one of the last six keys visited in this session.")
        self._recent_menu = QMenu(self._recent_button)
        self._recent_button.setMenu(self._recent_menu)
        self._recent_button.setEnabled(False)
        tb.addWidget(self._recent_button)

        copy_path_btn = QPushButton("Copy Path")
        describe_control(copy_path_btn, 'copy_path_btn')
        copy_path_btn.clicked.connect(self._copy_path)
        tb.addWidget(copy_path_btn)

        export_btn = QPushButton("Export .reg")
        describe_control(export_btn, 'export_btn')
        export_btn.clicked.connect(self._export_reg)
        tb.addWidget(export_btn)

        layout.addLayout(tb)

        self._build_search_bar(layout)

        # Main splitter: tree (left) + values (right)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        self._model = RegistryTreeModel()
        self._tree = QTreeView()
        self._tree.setModel(self._model)
        self._tree.setUniformRowHeights(True)
        self._tree.selectionModel().currentChanged.connect(self._on_key_selected)
        self._tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tree.customContextMenuRequested.connect(self._tree_context_menu)
        splitter.addWidget(self._tree)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(6, 0, 0, 0)
        self._last_write_label = QLabel("")
        set_role(self._last_write_label, "muted")
        right_layout.addWidget(self._last_write_label)
        self._write_access_label = QLabel("")
        self._write_access_label.setWordWrap(True)
        set_role(self._write_access_label, "muted")
        right_layout.addWidget(self._write_access_label)
        self._values_table = QTableWidget(0, 3)
        self._values_table.setHorizontalHeaderLabels(["Name", "Type", "Data"])
        describe_headers(self._values_table)
        apply_table_style(self._values_table)
        fit_table(self._values_table, stretch=(2,))
        self._values_table.setColumnWidth(0, 200)
        self._values_table.setColumnWidth(1, 120)
        self._values_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._values_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._values_table.verticalHeader().setVisible(False)
        right_layout.addWidget(self._values_table)
        self._build_navigation_start(right_layout)
        self._values_table.hide()
        splitter.addWidget(right)
        splitter.setSizes([380, 620])

        layout.addWidget(splitter, 1)

        # Keyboard shortcut: Ctrl+C copies selected value data
        QShortcut(QKeySequence("Ctrl+C"), self._values_table).activated.connect(self._copy_selected_value)

        self._widget = root
        explain_widget(root, introduction=True)
        return root

    def _build_search_bar(self, layout):
        # Search bar
        search_row = QHBoxLayout()
        search_row.setContentsMargins(0, 0, 0, 0)
        self._search_input = QLineEdit()
        describe_control(self._search_input, '_search_input')
        self._search_input.setPlaceholderText("Search text (under the current key)...")
        self._search_input.returnPressed.connect(self._run_search)
        search_row.addWidget(self._search_input, stretch=1)
        self._search_values = QCheckBox("Value data")
        describe_control(self._search_values, '_search_values')
        search_row.addWidget(self._search_values)
        search_row.addWidget(QLabel("or changed in"))
        self._recent_combo = QComboBox()
        describe_control(self._recent_combo, '_recent_combo')
        for label, days in (("(any time)", 0), ("last 1 day", 1), ("last 7 days", 7), ("last 30 days", 30)):
            self._recent_combo.addItem(label, days)
        search_row.addWidget(self._recent_combo)
        search_btn = QPushButton("Search")
        describe_control(search_btn, 'search_btn')
        search_btn.clicked.connect(self._run_search)
        search_row.addWidget(search_btn)
        self._search_status = QLabel("")
        set_role(self._search_status, "muted")
        search_row.addWidget(self._search_status)
        layout.addLayout(search_row)
        self._results = QListWidget()
        self._results.setMaximumHeight(150)
        self._results.hide()
        self._results.itemActivated.connect(self._open_result)
        layout.addWidget(self._results)


    def _build_navigation_start(self, layout):
        self._navigation_start = QWidget()
        start = QVBoxLayout(self._navigation_start)
        empty = EmptyState('registry', "Choose a registry key", "Browse the tree, paste a path above, or open a bookmark below. This browser is read-only.", "Open bookmark")
        empty.action_triggered.connect(self._open_bookmark)
        start.addWidget(empty)
        self._bookmarks = QListWidget()
        self._bookmarks.setToolTip("Saved registry locations. Select a bookmark and choose Open bookmark, or double-click it to browse.")
        for label, path in _QUICK_NAV.items():
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, path)
            item.setToolTip(f"Browse {path}; no registry values are changed.")
            self._bookmarks.addItem(item)
        self._bookmarks.setCurrentRow(0)
        self._bookmarks.itemActivated.connect(lambda _item: self._open_bookmark())
        start.addWidget(self._bookmarks, 1)
        self._recent_keys_label = QLabel("Recent keys will appear here as you browse.")
        self._recent_keys_label.setWordWrap(True)
        set_role(self._recent_keys_label, "muted")
        start.addWidget(self._recent_keys_label)
        layout.addWidget(self._navigation_start, 1)

    def _open_bookmark(self):
        item = self._bookmarks.currentItem()
        if item is not None:
            self._open_key_path(item.data(Qt.ItemDataRole.UserRole))

    def _open_key_path(self, path):
        self._path_bar.setText(path)
        self._nav_to_path()

    def _on_key_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid() or self._model is None:
            return
        self._navigation_start.hide()
        self._values_table.show()
        apply_table_style(self._values_table)
        path = self._model.key_path(current)
        self._recent_keys = [path] + [p for p in self._recent_keys if p != path][:5]
        self._recent_keys_label.setText("Recent keys:\n" + "\n".join(self._recent_keys))
        self._recent_menu.clear()
        for recent in self._recent_keys:
            action = self._recent_menu.addAction(recent, lambda p=recent: self._open_key_path(p))
            action.setToolTip(f"Browse {recent}; no registry values are changed.")
        self._recent_button.setEnabled(True)
        self._path_bar.setText(path)
        when, why = self._model.last_write_for(current)
        if when is not None:
            self._last_write_label.setText(f"Last modified: {when:%Y-%m-%d %H:%M} UTC")
        else:
            self._last_write_label.setText(f"Last modified: could not read ({why})" if why else "")
        self._update_write_access(path)
        values = self._model.values_for(current)
        self._values_table.setRowCount(0)
        for name, type_str, data in values:
            row = self._values_table.rowCount()
            self._values_table.insertRow(row)
            name_item = centered_item(name)
            type_item = centered_item(type_str)
            data_item = centered_item(data)

            if name == "(Default)":
                name_item.setForeground(QColor(semantic("info")))
            if data == "(value not set)" or data == "—":
                data_item.setForeground(QColor(chrome("text_muted")))
            elif "DWORD" in type_str or "QWORD" in type_str:
                type_item.setForeground(QColor(semantic("info")))
            elif "BINARY" in type_str:
                type_item.setForeground(QColor(semantic("warning")))

            self._values_table.setItem(row, 0, name_item)
            describe_cell(self._values_table, 0, self._values_table.item(row, 0))
            self._values_table.setItem(row, 1, type_item)
            describe_cell(self._values_table, 1, self._values_table.item(row, 1))
            self._values_table.setItem(row, 2, data_item)
            describe_cell(self._values_table, 2, self._values_table.item(row, 2))

    def _update_write_access(self, path: str) -> None:
        """Who can write to the selected key, right where regedit itself makes
        you open a separate Permissions dialog to find out."""
        result = registry_acl.describe_write_access(path)
        if result.refused:
            set_role(self._write_access_label, "muted")
            self._write_access_label.setText(f"Write access: could not read ({result.refused})")
            return
        names = []
        unusual = []
        for w in result.writers:
            label = w.trustee if w.allowed else f"{w.trustee} (DENY)"
            names.append(label)
            if w.allowed and w.trustee.upper() not in _EXPECTED_WRITERS:
                unusual.append(w.trustee)
        if not names:
            set_role(self._write_access_label, "muted")
            self._write_access_label.setText("Write access: none granted in this key's own ACL")
            return
        text = "Write access: " + ", ".join(names)
        if unusual:
            set_role(self._write_access_label, "statusWarning")
            text += f"  -- unusual: {', '.join(unusual)}"
        else:
            set_role(self._write_access_label, "muted")
        self._write_access_label.setText(text)

    def _copy_path(self) -> None:
        idx = self._tree.currentIndex()
        if idx.isValid() and self._model:
            QApplication.clipboard().setText(self._model.key_path(idx))

    def _copy_selected_value(self) -> None:
        items = self._values_table.selectedItems()
        if items:
            QApplication.clipboard().setText(items[-1].text())

    def _export_reg(self) -> None:
        idx = self._tree.currentIndex()
        if not idx.isValid() or self._model is None:
            QMessageBox.information(self._widget, "Export", "Select a key first.")
            return
        path = self._model.key_path(idx)
        file, _ = QFileDialog.getSaveFileName(
            self._widget, "Export Registry Key", f"{path.split(chr(92))[-1]}.reg", "Registry Files (*.reg)"
        )
        if not file:
            return
        # Off the UI thread: exporting a big branch (HKLM\\SOFTWARE) takes
        # reg.exe many seconds, and the window froze until it finished.
        widget = self._widget

        def _done(result) -> None:
            if result.returncode == 0:
                QMessageBox.information(widget, "Export", f"Exported to:\n{file}")
            else:
                QMessageBox.critical(widget, "Export Failed", result.stderr or result.stdout)

        def _failed(err: str) -> None:
            QMessageBox.critical(widget, "Export Failed", err)

        run_off_ui(
            lambda: subprocess.run(
                ["reg", "export", path, file, "/y"],
                capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            ),
            _done, _failed, guard=widget)

    def _nav_to_path(self) -> None:
        """Expand tree to the path typed in path bar."""
        text = self._path_bar.text().strip()
        if not text or self._model is None:
            return
        # Find matching root
        parts = text.replace("/", "\\").split("\\")
        # Find root index
        for row in range(self._model.rowCount()):
            root_idx = self._model.index(row, 0)
            if self._model.data(root_idx) == parts[0]:
                idx = root_idx
                for part in parts[1:]:
                    self._tree.expand(idx)
                    found = False
                    for child_row in range(self._model.rowCount(idx)):
                        child = self._model.index(child_row, 0, idx)
                        if self._model.data(child, Qt.ItemDataRole.DisplayRole) == part:
                            idx = child
                            found = True
                            break
                    if not found:
                        break
                self._tree.setCurrentIndex(idx)
                self._tree.scrollTo(idx)
                return

    def _open_result(self, item) -> None:
        self._path_bar.setText(item.data(Qt.ItemDataRole.UserRole))
        self._nav_to_path()

    def _run_search(self) -> None:
        text = self._search_input.text().strip()
        days = self._recent_combo.currentData()
        root = self._path_bar.text().strip()
        if not root:
            self._search_status.setText("Select a key (or type a path) to search under first.")
            return
        if not text and not days:
            return
        self._search_status.setText("Searching...")
        since = (datetime.datetime.utcnow() - datetime.timedelta(days=days)) if days else None
        in_values = self._search_values.isChecked()

        def work(worker):
            return registry_scan.scan(root, text=text, in_values=in_values, modified_since=since,
                                      is_cancelled=lambda: worker.is_cancelled)

        w = Worker(work)
        w.signals.result.connect(self._on_search_result)
        w.signals.error.connect(self._on_search_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_search_error(self, e) -> None:
        if self._widget is None:
            return
        set_role(self._search_status, "statusError")
        self._search_status.setText(f"Search failed: {e}")

    def _on_search_result(self, res) -> None:
        if self._widget is None:
            return
        self._results.clear()
        for h in sorted(res.hits, key=lambda h: h.last_write, reverse=True):
            label = f"{h.path}   [{h.what}, {h.last_write:%Y-%m-%d %H:%M} UTC]"
            if h.detail:
                label += f"  {h.detail}"
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, h.path)
            self._results.addItem(item)
        self._results.setVisible(bool(res.hits))
        note = f"{len(res.hits)} hit(s) in {res.keys_visited} keys"
        if res.truncated:
            note += " (stopped at a limit)"
            set_role(self._search_status, "statusWarning")
        elif res.refused:
            note += f"; {len(res.refused)} key(s) could not be read"
            set_role(self._search_status, "statusWarning")
        elif res.hits:
            set_role(self._search_status, "statusSuccess")
        else:
            set_role(self._search_status, "muted")
        self._search_status.setText(note)

    def _tree_context_menu(self, pos) -> None:
        idx = self._tree.indexAt(pos)
        if not idx.isValid() or self._model is None:
            return
        menu = QMenu(self._tree)
        describe_control(menu.addAction("Copy Key Path", self._copy_path))
        describe_control(menu.addAction("Export .reg", self._export_reg))
        explain_widget(menu)
        menu.exec(self._tree.viewport().mapToGlobal(pos))

    def on_activate(self) -> None:
        pass

    def on_deactivate(self) -> None:
        self.cancel_all_workers()

    def on_start(self, app) -> None:
        self.app = app

    def on_stop(self) -> None:
        self.cancel_all_workers()
