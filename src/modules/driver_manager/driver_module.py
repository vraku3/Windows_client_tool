import csv  # noqa: F401 -- used by the _dm_* mixins
import datetime
import logging
import os  # noqa: F401 -- used by the _dm_* mixins
import subprocess
from html import escape as _html_escape  # noqa: F401 -- used by the _dm_* mixins
from typing import Dict, List, Optional, Tuple

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView, QLineEdit, QLabel,
    QProgressBar, QFileDialog, QCheckBox, QApplication, QMenu,
    QStackedWidget, QComboBox, QMessageBox, QInputDialog,
)
from PyQt6.QtCore import Qt, QThreadPool, QItemSelectionModel
from PyQt6.QtGui import QColor

from core.admin_utils import is_admin  # noqa: F401 -- used by the _dm_* mixins
from core.base_module import BaseModule
from core.confirm import confirm_destructive
from core.events import NAV_REQUEST_MODULE, NavRequestData
from core.module_groups import ModuleGroup
from core.search_provider import SearchProvider
from core.semantic_colors import semantic
from core.table_ui import (
    centered_item, center_header, fit_columns_once, NumericSortItem,
    restore_column_widths, save_column_widths,
)
from core.widget_life import widget_is_valid
from core.worker import COMWorker, Worker
from core.offload import run_off_ui
from modules.diagnose.help_ui import explain, explain_menu
from modules.driver_manager.driver_grouping import DriverGroup, group_drivers
from modules.driver_manager.help_text import INTRO, CONTROLS, HEADERS, TABS
from modules.driver_manager.driver_reader import (  # noqa: F401 -- some names are used by the _dm_* mixins
    DriverInfo, classify_provider, fetch_drivers, list_restore_points,
    published_name_for, _dedup_key, _PSEUDO_CLASSES,
)
from modules.driver_manager.driver_search_provider import DriverSearchProvider
from modules.driver_manager.vendor_updates.provider import (  # noqa: F401 -- some names are used by the _dm_* mixins
    provider_for, no_provider_reason, NoProviderReason, is_held_driver, HELD_REASON, HELD_STATUS,
)
from modules.driver_manager.vendor_updates import pipeline as vendor_pipeline  # noqa: F401 -- used by the _dm_* mixins
from modules.driver_manager.vendor_updates.nvidia_provider import NvidiaProvider  # noqa: F401 -- import registers the provider
from ui.error_banner import ErrorBanner
from modules.driver_manager.vendor_updates.amd_provider import AmdProvider  # noqa: F401 -- import registers the provider
from modules.driver_manager.vendor_updates.realtek_provider import RealtekProvider  # noqa: F401 -- import registers the provider
from modules.driver_manager.vendor_updates.rollback import (  # noqa: F401 -- used by the _dm_updates mixin
    rollback as rollback_one, bulk_rollback as bulk_rollback_all,
)
from modules.driver_manager.vendor_updates.pipeline import InstallResult  # noqa: F401 -- tests build these via dmod.InstallResult(...)
from modules.driver_manager.vendor_updates import update_history
from ui.empty_state import EmptyState
from ui.glance import GlanceStrip, GlanceTile
from ui.table_style import apply_table_style

logger = logging.getLogger(__name__)

COLUMNS = ["Device Name", "Class", "Version", "Date", "Publisher", "Provider", "Signed", "Status", "Update Status"]

FLAG_FILTER_OPTIONS = ["All", "Signed only", "Unsigned only", "Has error", "No driver installed", "Old"]

# A machine with default scheduled checkpoints can have dozens of restore
# points; the System Restore Points QMessageBox caps its DISPLAY at this
# many (newest first), never the underlying data, or the box grows
# unreadably tall.
_RESTORE_POINTS_DISPLAY_LIMIT = 20

# Task 8: the full inventory export -- distinct from COLUMNS/_do_export
# (which respect the current filter/visible rows and the table's own
# provider-classified view) -- carries the full field set including the
# Task 1/2/3 additions (hardware_id, whql_certified, inf_name).
_INVENTORY_COLUMNS = [
    "Device Name", "Class", "Version", "Date", "Publisher", "Signed",
    "WHQL Certified", "Error Code", "Hardware ID", "INF Name", "Flags",
]


def _inventory_row(d: DriverInfo) -> list:
    return [d.device_name, d.driver_class, d.version, d.date, d.publisher,
            d.signed, d.whql_certified, d.error_code, d.hardware_id,
            d.inf_name, d.flags]


def _row_dedup_key(name_item) -> str:
    """The same key `driver_reader._dedup_key` computes for a `DriverInfo`,
    rebuilt here from what `_populate` stores on a row's column-0 item --
    `device_id` (via UserRole) when the driver has one, else the identical
    name-based fallback. Task 36 established `device_name` is NOT a unique
    key (several distinct physical devices commonly share a generic name,
    e.g. multiple "USB Root Hub" entries) -- resolving a right-clicked or
    exported row back to its own `DriverInfo` by name alone can silently
    act on the wrong physical device. See `_on_context_menu`/`_do_export`.
    """
    device_id = name_item.data(Qt.ItemDataRole.UserRole) or ""
    return device_id or f"\x00name:{name_item.text()}"


def _update_status_text(driver: DriverInfo, history_by_id: Dict[str, "update_history.DeviceHistory"]) -> str:
    """The Update Status column's text for one row. A dash for a device
    with no configured update source at all -- "Not checked yet" there
    would wrongly imply checking is even possible. history_by_id: the
    WHOLE history store, loaded once per _populate()/_do_export() call
    rather than once per row (update_history.get_all() vs. N calls to
    get()) -- _populate runs on every filter keystroke. A held AMD display
    device says so, ahead of everything else: it is never checked here."""
    if is_held_driver(driver):
        return HELD_STATUS
    if provider_for(driver) is None:
        return "—"
    return update_history.status_label(driver.version, history_by_id.get(driver.device_id))


def _style_status_cell(item: QTableWidgetItem, text: str) -> None:
    t_lower = text.lower()
    if "available" in t_lower or "newer" in t_lower:
        item.setText(f"⬆ {text}" if not text.startswith("⬆") else text)
        item.setForeground(QColor(semantic("warning")))
    elif "up to date" in t_lower or "current" in t_lower:
        item.setText(f"✓ {text}" if not text.startswith("✓") else text)
        item.setForeground(QColor(semantic("success")))
    elif "failed" in t_lower or "error" in t_lower:
        item.setText(f"⚠ {text}" if not text.startswith("⚠") else text)
        item.setForeground(QColor(semantic("error")))


def _date_sort_value(date_str: str) -> float:
    if not date_str:
        return 0.0
    try:
        return datetime.datetime.strptime(date_str, "%Y-%m-%d").timestamp()
    except ValueError:
        return 0.0
    except OSError:
        # .timestamp() itself raises on a validly-parsed but out-of-range
        # date -- e.g. 1601-01-01, the CIM_DATETIME/FILETIME zero-epoch
        # sentinel WMI can report for a device with no genuine driver
        # date. strptime succeeded; the crash is in the conversion after
        # it, so a bare `except ValueError` around strptime doesn't catch
        # it. Group it with the unparseable case rather than crashing
        # _populate() (which runs on every refresh, filter keystroke,
        # checkbox toggle and flag-combo change).
        return 0.0


def _install_verdict(old_version: str, fresh_version: Optional[str]) -> Tuple[bool, str]:
    """(confirmed, sentence) for an install the installer called a success.

    The installer's exit code is not evidence: pnputil and Windows Update both
    succeed when Windows keeps a better-ranked driver it already had. Only the
    version Windows reports AFTERWARDS, read back and different from before,
    confirms the device moved. A read that failed is said, never guessed.
    """
    if not fresh_version:
        return False, ("the installer reported success, but the installed version "
                       "could not be read back -- click Refresh to check")
    if (old_version or "").strip() == fresh_version.strip():
        return False, (f"the installer reported success, but Windows still reports "
                       f"version {fresh_version} -- it may have kept the driver it "
                       f"already had, or need a restart")
    return True, f"Windows now reports version {fresh_version}"


def _rollback_verdict(token: str, now_inf: Optional[str]) -> Tuple[bool, str]:
    """(confirmed, sentence) for a rollback pnputil accepted.

    `pnputil /add-driver <old.inf> /install` exits 0 while Windows keeps the
    device on the NEWER package: it installs the best-ranked driver, and a
    newer date wins over an older one of the same rank. Only the package the
    device uses afterwards says whether it moved back.
    """
    if not now_inf:
        return False, ("pnputil accepted the old package, but the driver the device "
                       "uses now could not be read back -- click Refresh to check")
    if now_inf.strip().lower() == token.strip().lower():
        return True, f"the device is back on {token}"
    return False, (f"pnputil accepted {token}, but the device still uses {now_inf}: "
                   f"Windows ranks the newer driver higher. Use Device Manager > "
                   f"Properties > Driver > Roll Back Driver instead")


def _ask_baseline_name(parent) -> Optional[str]:
    name, ok = QInputDialog.getText(parent, "Save Baseline", "Baseline name:")
    return name.strip() if ok and name.strip() else None


def _choose_baseline(parent, metas: list) -> Optional[str]:
    if not metas:
        return None
    names = [m.name for m in metas]
    choice, ok = QInputDialog.getItem(
        parent, "Diff Against Baseline", "Baseline:", names, 0, False)
    return choice if ok else None


# Imported here, after every helper above exists: the mixins reach this
# module's names as `_dm.<name>` at call time (see their docstrings).
from modules.driver_manager._dm_tools import _ToolsMixin  # noqa: E402
from modules.driver_manager._dm_updates import _UpdatesMixin  # noqa: E402


class DriverModule(_UpdatesMixin, _ToolsMixin, BaseModule):
    name = "Driver Manager"
    icon = "🖨️"
    description = "View and manage installed drivers"
    #: Reading and browsing is always available with no elevation; the one
    #: destructive action (uninstalling a driver package) calls
    #: require_admin() itself and is refused with a message pointing at the
    #: "Restart as Admin" banner rather than failing silently.
    requires_admin = False
    #: Phase 1: reads (unchanged from Phase 0) need no elevation; only the
    #: new vendor-update write action below checks is_admin() itself.
    read_only_unelevated = True
    group = ModuleGroup.SYSTEM

    #: D23 sort-column persistence key prefix. Mirrors DebloatModule's
    #: `_CONFIG_PREFIX` pattern (src/modules/debloat/debloat_module.py).
    _CONFIG_PREFIX = "modules.driver_manager"

    def __init__(self):
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._table: Optional[QTableWidget] = None
        self._table_stack: Optional[QStackedWidget] = None
        self._empty: Optional[EmptyState] = None
        self._progress: Optional[QProgressBar] = None
        self._status_lbl: Optional[QLabel] = None
        self._filter_edit: Optional[QLineEdit] = None
        self._flag_filter_combo: Optional[QComboBox] = None
        self._select_flagged_btn: Optional[QPushButton] = None
        self._hide_pseudo_cb: Optional[QCheckBox] = None
        self._refresh_btn: Optional[QPushButton] = None
        self._export_btn: Optional[QPushButton] = None
        self._group_cb: Optional[QCheckBox] = None
        self._export_inventory_btn: Optional[QPushButton] = None
        self._cancel_backup_btn: Optional[QPushButton] = None
        self._backup_worker: Optional[Worker] = None
        self._restore_points_btn: Optional[QPushButton] = None
        self._check_all_updates_btn: Optional[QPushButton] = None
        self._undo_all_updates_btn: Optional[QPushButton] = None
        # [list of DriverInfo] -- a single-element cell, not reassigned after
        # this, so DriverSearchProvider (built once in get_search_provider(),
        # itself called from on_start() before create_widget() ever runs) can
        # hold this same object and still see every future refresh's data.
        self._drivers_ref = [[]]
        # Rollback tokens (snapshot_before_install()'s return value) for
        # every vendor update applied this session, keyed on DriverInfo's
        # own device_id -- never on the published OEM name, which changes
        # after Refresh (Finding I1, final-review). Consumed by Task 9's
        # rollback UI.
        self._applied_update_tokens: Dict[str, str] = {}
        self._sort_col: int = -1
        #: C07 follow-up: has `_populate()` already run its one-time
        #: resizeColumnsToContents() fit this session? See `_populate()`.
        self._columns_fitted_this_session = False
        self._inventory_loading = False
        self._inventory_loaded = False
        #: A filter requested before this module's widget existed, applied
        #: once `_filter_edit` is built (Updates routes a driver offer here).
        self._pending_nav_filter: str = ""

    def create_widget(self) -> QWidget:
        self._widget = QWidget()
        layout = QVBoxLayout(self._widget)
        layout.setContentsMargins(8, 8, 8, 8)

        self._error_banner = ErrorBanner()
        self._error_banner.hide()
        layout.addWidget(self._error_banner)
        self._build_glance(layout)

        toolbar = self._build_toolbar()
        layout.addLayout(toolbar)
        if self._pending_nav_filter:
            self._filter_edit.setText(self._pending_nav_filter)
            self._pending_nav_filter = ""

        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setFixedHeight(4)
        self._progress.hide()
        layout.addWidget(self._progress)

        self._table = QTableWidget(0, len(COLUMNS))
        self._table.setHorizontalHeaderLabels(COLUMNS)
        for i in range(len(COLUMNS)):
            self._table.horizontalHeader().setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
        self._table.setColumnWidth(0, 260)
        center_header(self._table)
        apply_table_style(self._table, date_columns=(3,))
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSortingEnabled(True)
        self._table.horizontalHeader().setSortIndicatorShown(True)
        self._table.horizontalHeader().sectionClicked.connect(self._on_header_click)
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._on_context_menu)
        self._table.cellDoubleClicked.connect(self._on_cell_double_clicked)

        self._table_stack = QStackedWidget()
        self._table_stack.addWidget(self._table)
        self._empty = EmptyState(
            'refresh', "Driver inventory", "Driver inventory loads automatically when this pane opens.", "Refresh")
        self._empty.action_triggered.connect(self._do_refresh)
        self._table_stack.addWidget(self._empty)
        layout.addWidget(self._table_stack, 1)

        self._table_stack.setCurrentIndex(1)

        # D23: restore the last sort column/order this session saved in
        # on_deactivate. Done ONCE here, via the header's indicator, rather
        # than reloaded from config on every _populate() call -- _populate
        # runs on every filter keystroke, hide-pseudo toggle and flag-combo
        # change, and a per-call reload-and-reapply silently reverted an
        # in-session header click back to the last-persisted order the
        # moment any of those fired. setSortingEnabled(True) (above) makes
        # the table re-sort itself on every future row rebuild using
        # whatever the header's indicator currently says, so setting it
        # once here is sufficient -- a later click updates it directly
        # (see _on_header_click) and on_deactivate persists whatever it
        # ends up at.
        cfg = self.app.config if self.app else None
        sort_col = int(cfg.get(f"{self._CONFIG_PREFIX}.sort_column", 0) or 0) if cfg else 0
        sort_order = (Qt.SortOrder(int(cfg.get(f"{self._CONFIG_PREFIX}.sort_order",
                      int(Qt.SortOrder.AscendingOrder.value)) or 0)) if cfg
                      else Qt.SortOrder.AscendingOrder)
        self._table.horizontalHeader().setSortIndicator(sort_col, sort_order)
        self._sort_col = sort_col

        # C07: restore any column widths saved from a previous session.
        if cfg is not None:
            restore_column_widths(self._table, cfg.get, self._CONFIG_PREFIX)

        explain(self._widget, INTRO, CONTROLS, HEADERS, TABS)
        return self._widget

    def _build_toolbar(self) -> QVBoxLayout:
        """Build and return the toolbar layout with all widgets and signal connections.

        Three short rows, not one: the single row of nineteen widgets summed
        to a ~3400px minimum width, so at an ordinary window size the Filter
        box was clipped and the table needed a horizontal scrollbar to reach
        its last columns. Top row is what you look at (refresh, filter),
        the middle row is what you do to drivers (update, system), and the
        bottom row is files plus the status text.
        """
        toolbar = QVBoxLayout()
        toolbar.setSpacing(4)
        view_row = QHBoxLayout()
        action_row = QHBoxLayout()
        file_row = QHBoxLayout()
        toolbar.addLayout(view_row)
        toolbar.addLayout(action_row)
        toolbar.addLayout(file_row)
        self._refresh_btn = QPushButton("Refresh")
        self._export_btn = QPushButton("Export CSV")
        self._export_inventory_btn = QPushButton("Export Inventory")
        snapshots_btn = QPushButton("Snapshots ▾")
        snapshots_menu = QMenu(snapshots_btn)
        snapshots_menu.addAction("Save Baseline...", self._save_baseline_action)
        snapshots_menu.addAction("Diff Against...", self._diff_against_baseline_action)
        snapshots_btn.setMenu(snapshots_menu)
        self._restore_points_btn = QPushButton("System Restore Points")
        self._check_all_updates_btn = QPushButton("Check All for Updates")
        self._driver_store_btn = QPushButton("DriverStore Cleanup")
        self._driver_store_btn.setToolTip(
            "List the OEM driver packages in the DriverStore and mark superseded ones. "
            "Removing one uses pnputil /delete-driver after a confirmation and needs administrator rights.")
        self._undo_all_updates_btn = QPushButton("Undo All Updates This Session")
        self._undo_all_updates_btn.setEnabled(False)  # enabled once self._applied_update_tokens is non-empty
        devmgr_btn = QPushButton("Open Device Manager")
        wu_btn = QPushButton("Check Windows Update")
        wu_btn.setToolTip(
            "Opens Windows Update settings — this app does not match a "
            "specific device to a specific driver update.")
        self._backup_btn = QPushButton("Backup Drivers")
        self._cancel_backup_btn = QPushButton("Cancel (stops after current file)")
        self._cancel_backup_btn.setVisible(False)
        self._filter_edit = QLineEdit()
        self._filter_edit.setPlaceholderText("Filter by name or class...")
        self._flag_filter_combo = QComboBox()
        self._flag_filter_combo.addItems(FLAG_FILTER_OPTIONS)
        self._select_flagged_btn = QPushButton("Select flagged")
        self._hide_pseudo_cb = QCheckBox("Hide pseudo-devices")
        self._hide_pseudo_cb.setChecked(True)
        self._group_cb = QCheckBox("Group identical drivers")
        self._group_cb.setChecked(True)
        self._group_cb.setToolTip(
            "Show devices that run the same driver as ONE row with a count "
            "(32 identical processors become one \"AMD Processor  x32\" row). "
            "Double-click a grouped row to see the individual devices.")
        self._status_lbl = QLabel("Click Refresh to load drivers.")
        self._status_lbl.setToolTip("Counts and results from the latest inventory or driver action. Issue flags use Windows-reported errors and signature metadata; a flag is a reason to inspect details, not proof the device is faulty.")
        interval = self.get_refresh_interval()
        auto_refresh_lbl = QLabel(f"Auto-refreshes every {interval // 1000}s")
        auto_refresh_lbl.setObjectName("muted")
        auto_refresh_lbl.setToolTip("The app rereads driver inventory on this interval while the module is active. Refreshing does not install or remove drivers.")
        view_row.addWidget(self._refresh_btn)
        view_row.addWidget(QLabel("Filter:"))
        view_row.addWidget(self._filter_edit, 1)
        view_row.addWidget(QLabel("Flag:"))
        view_row.addWidget(self._flag_filter_combo)
        view_row.addWidget(self._select_flagged_btn)
        view_row.addWidget(self._hide_pseudo_cb)
        view_row.addWidget(self._group_cb)

        action_row.addWidget(self._check_all_updates_btn)
        action_row.addWidget(self._driver_store_btn)
        action_row.addWidget(wu_btn)
        action_row.addWidget(self._undo_all_updates_btn)
        action_row.addSpacing(12)
        action_row.addWidget(devmgr_btn)
        action_row.addWidget(self._restore_points_btn)
        action_row.addWidget(snapshots_btn)
        action_row.addStretch()

        file_row.addWidget(self._backup_btn)
        file_row.addWidget(self._cancel_backup_btn)
        file_row.addWidget(self._export_btn)
        file_row.addWidget(self._export_inventory_btn)
        file_row.addStretch()
        file_row.addWidget(self._status_lbl)
        file_row.addWidget(auto_refresh_lbl)

        # Connect button signals
        self._refresh_btn.clicked.connect(self._do_refresh)
        self._export_btn.clicked.connect(self._do_export)
        self._export_inventory_btn.clicked.connect(self._export_inventory)
        devmgr_btn.clicked.connect(self._open_devmgr)
        self._restore_points_btn.clicked.connect(self._show_restore_points)
        self._check_all_updates_btn.clicked.connect(self._check_all_for_updates)
        self._driver_store_btn.clicked.connect(self._open_driver_store)
        self._undo_all_updates_btn.clicked.connect(self._undo_all_updates_this_session)
        wu_btn.clicked.connect(self._open_windows_update_settings)
        self._backup_btn.clicked.connect(self._backup_drivers)
        self._cancel_backup_btn.clicked.connect(self._on_cancel_backup)
        self._select_flagged_btn.clicked.connect(self._select_all_flagged)
        self._filter_edit.textChanged.connect(
            lambda txt: self._populate(self._drivers_ref[0], txt)
        )
        self._hide_pseudo_cb.stateChanged.connect(
            lambda _state: self._populate(self._drivers_ref[0], self._filter_edit.text())
        )
        self._group_cb.stateChanged.connect(lambda _state: self._on_group_toggled())
        self._flag_filter_combo.currentTextChanged.connect(
            lambda _txt: self._populate(self._drivers_ref[0], self._filter_edit.text())
        )

        return toolbar

    def on_start(self, app) -> None:
        self.app = app

    def on_activate(self) -> None:
        if not self._inventory_loaded:
            self._do_refresh()

    def receive_navigation(self, payload) -> None:
        """Apply a filter requested by another module (Updates driver routing).

        The filter is a device name, class or manufacturer. If the widget does
        not exist yet it is stored and applied when `create_widget` builds the
        toolbar; never call this from a worker thread.
        """
        text = str((payload or {}).get("filter", "") or "").strip()
        if not text:
            return
        if self._filter_edit is None:
            self._pending_nav_filter = text
            return
        self._filter_edit.setText(text)
        if self._status_lbl is not None:
            self._status_lbl.setText(f"Filtered to {text} from Updates.")

    def get_refresh_interval(self) -> Optional[int]:
        return 60_000

    def refresh_data(self) -> None:
        self._do_refresh()

    def get_search_provider(self) -> Optional[SearchProvider]:
        # A fresh instance per call, same as DebloatSearchProvider -- but
        # unlike that one, this needs a LIVE handle: there is no catalog file
        # to re-read, only whatever the last refresh put in _drivers_ref.
        # Passing the shared cell (never reassigned -- see __init__) means
        # every instance, however many are built, sees the same live data.
        return DriverSearchProvider(self._drivers_ref)

    def on_deactivate(self) -> None:
        header = self._table.horizontalHeader() if self._table else None
        if header is not None and self.app and getattr(self.app, "config", None):
            # `Qt.SortOrder` is a plain `enum.Enum` in this PyQt6 build, not
            # `IntEnum` -- `int(header.sortIndicatorOrder())` raises
            # `TypeError: int() argument must be a string, a bytes-like
            # object or a real number, not 'SortOrder'` (confirmed by a
            # real test exercising this exact call). `.value` first.
            self.app.config.set(f"{self._CONFIG_PREFIX}.sort_column",
                                int(header.sortIndicatorSection()))
            self.app.config.set(f"{self._CONFIG_PREFIX}.sort_order",
                                int(header.sortIndicatorOrder().value))
        if self._table is not None and self.app and getattr(self.app, "config", None):
            save_column_widths(self._table, self.app.config.set, self._CONFIG_PREFIX)
        # Nothing is cancelled on leaving the pane: a driver install keeps
        # running in pnputil either way, and a cancelled Worker never emits
        # its result -- which is where the undo token and history are saved.
        # The page is permanent, so a worker finishing later still lands.

    def on_stop(self) -> None:
        self.cancel_all_workers()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _on_header_click(self, logical_index: int) -> None:
        if self._table is None:
            return
        hdr = self._table.horizontalHeader()
        if logical_index == self._sort_col:
            # Toggle order when clicking the same column
            order = hdr.sortIndicatorOrder()
            order = Qt.SortOrder.DescendingOrder if order == Qt.SortOrder.AscendingOrder else Qt.SortOrder.AscendingOrder
        else:
            order = Qt.SortOrder.AscendingOrder
        self._sort_col = logical_index
        self._table.sortItems(logical_index, order)

    def _populate(self, drivers: List[DriverInfo], filter_text: str = "") -> None:
        if self._table is None:
            return
        ft = filter_text.lower()
        hide_pseudo = self._hide_pseudo_cb.isChecked() if self._hide_pseudo_cb else True
        flag = self._flag_filter_combo.currentText() if self._flag_filter_combo else "All"
        visible = [
            d for d in drivers
            if (not ft or ft in d.device_name.lower() or ft in d.driver_class.lower()
                or ft in (d.publisher or "").lower())
            and not (hide_pseudo and d.driver_class in _PSEUDO_CLASSES)
            and (flag == "All"
                 or (flag == "Signed only" and d.signed)
                 or (flag == "Unsigned only" and not d.signed and "No driver installed" not in d.flags)
                 or (flag == "No driver installed" and "No driver installed" in d.flags)
                 or (flag == "Has error" and d.error_code != 0)
                 or (flag == "Old" and "Old" in d.flags))
        ]
        # Sorting must be OFF while rows are filled. With it on, setting a
        # row's first cell re-sorts the table, so the row moves and the rest
        # of that row's cells (class, version, publisher...) land on whatever
        # row is now at that index. Measured on the real machine: 238 of 338
        # rows showed another device's data or nothing at all -- a driver
        # manager displaying the wrong driver version. Turning it back on at
        # the end re-sorts ONCE, by the header's current indicator, so a sort
        # the user chose still holds.
        sorting_was_on = self._table.isSortingEnabled()
        self._table.setSortingEnabled(False)
        self._table.setUpdatesEnabled(False)
        try:
            self._fill_rows(visible)
        finally:
            self._table.setUpdatesEnabled(True)
            self._table.setSortingEnabled(sorting_was_on)

        # C07 follow-up: fit Interactive columns to content ONCE, on the
        # first real population this session, when nothing was persisted
        # for them -- never again after that (_populate runs on every
        # filter keystroke, hide-pseudo toggle and flag-combo change; doing
        # this every time would silently undo an in-session column drag,
        # the same class of bug Task 35 fixed for sort order).
        if not self._columns_fitted_this_session:
            self._columns_fitted_this_session = True
            cfg = self.app.config if self.app else None
            if cfg is not None:
                fit_columns_once(self._table, cfg.get, self._CONFIG_PREFIX)
            else:
                self._table.resizeColumnsToContents()

    def _fill_rows(self, visible: List[DriverInfo]) -> None:
        """Write `visible` into the table. Sorting must already be off."""
        self._table.setRowCount(len(visible))
        # Loaded ONCE for the whole population, not once per row --
        # _populate runs on every filter keystroke, hide-pseudo toggle
        # and flag-combo change, and update_history.get() alone (a file
        # read+parse per call) would re-read the same small JSON file
        # once per VISIBLE ROW every time any of those fire.
        history_by_id = update_history.get_all()
        grouping = self._group_cb.isChecked() if self._group_cb else False
        groups = (group_drivers(visible) if grouping
                  else [DriverGroup((d,)) for d in visible])
        self._table.setRowCount(len(groups))
        for r, group in enumerate(groups):
            d = group.representative
            provider = classify_provider(d.publisher)
            name = (f"{d.device_name}  \u00d7{group.count}"
                    if group.count > 1 else d.device_name)
            values = [
                name, d.driver_class, d.version, d.date,
                d.publisher, provider, "\u2713" if d.signed else "\u2717",
                group.flags, _update_status_text(d, history_by_id),
            ]
            for c, val in enumerate(values):
                if c == 3:
                    item = NumericSortItem(str(val), _date_sort_value(d.date))
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                else:
                    item = centered_item(str(val), sortable=(c == 0))
                item.setToolTip(f"{d.device_name}\nWindows device ID: {d.device_id or 'not reported'}\n"
                                f"Driver: {d.version or 'not reported'}; INF: {d.inf_name or 'not reported'}\n"
                                f"Findings: {d.flags or 'none reported'}\n{HEADERS[COLUMNS[c]]}")
                if c == 0:
                    # Task 36: device_name alone can't tell two distinct
                    # devices apart. Carry the real identity on the row so
                    # a later context-menu click or export can resolve it
                    # back to the right DriverInfo -- see _row_dedup_key.
                    # A grouped row carries its representative's id here
                    # and the whole group beside it (UserRole + 1), which
                    # is what double-click, export and the status-cell
                    # refresh use to reach the other devices.
                    item.setData(Qt.ItemDataRole.UserRole, d.device_id)
                    item.setData(Qt.ItemDataRole.UserRole + 1, group)
                    if group.count > 1:
                        item.setToolTip(
                            f"{group.count} devices use this driver. "
                            "Double-click to list them.")
                self._table.setItem(r, c, item)
            self._style_driver_row(r, d, group)

    def _style_driver_row(self, r: int, d: DriverInfo, group: DriverGroup) -> None:
        if d.error_code != 0:
            for c in (0, 7):
                cell = self._table.item(r, c)
                if cell:
                    cell.setForeground(QColor(semantic("error")))
        signed_cell = self._table.item(r, 6)
        if signed_cell:
            signed_cell.setForeground(QColor(semantic("success") if d.signed else semantic("error")))
        flags_cell = self._table.item(r, 7)
        if flags_cell and "Old" in group.flags:
            flags_cell.setForeground(QColor(semantic("warning")))
        status_cell = self._table.item(r, 8)
        if status_cell:
            _style_status_cell(status_cell, status_cell.text())

    def _on_group_toggled(self) -> None:
        if self._table is None:
            return
        data = self._drivers_ref[0]
        self._populate(data, self._filter_edit.text() if self._filter_edit else "")
        if data and self._status_lbl:
            self._status_lbl.setText(self._status_summary(data))

    def _status_summary(self, data: List[DriverInfo]) -> str:
        issues = sum(1 for d in data if d.error_code != 0 or not d.signed)
        if self._group_cb is not None and self._group_cb.isChecked():
            return (f"{len(data)} devices, {len(group_drivers(data))} distinct "
                    f"drivers, {issues} with issues.")
        return f"{len(data)} drivers, {issues} with issues."

    def _select_all_flagged(self) -> None:
        if self._table is None:
            return
        self._table.clearSelection()
        selection = self._table.selectionModel()
        if selection is None:
            return
        for r in range(self._table.rowCount()):
            flags_item = self._table.item(r, 7)
            if flags_item and flags_item.text().strip():
                selection.select(self._table.model().index(r, 0),
                                 QItemSelectionModel.SelectionFlag.Select
                                 | QItemSelectionModel.SelectionFlag.Rows)

    def _do_refresh(self) -> None:
        if self._inventory_loading:
            return
        self._inventory_loading = True
        if self._table_stack is not None:
            self._empty.set_variant("loading", progress_text="Reading installed drivers and problem devices.")
            self._table_stack.setCurrentIndex(1)
        if self._refresh_btn:
            self._refresh_btn.setEnabled(False)
        if self._status_lbl:
            self._status_lbl.setText("Loading...")
        if self._progress:
            self._progress.show()
        if self._table:
            self._table.setRowCount(0)

        worker = COMWorker(lambda _w: fetch_drivers())

        def on_result(data: List[DriverInfo]) -> None:
            # Guard against the widget having been torn down (module
            # switched away, app shutting down, or -- in tests -- the
            # module instance from a previous test) by the time this
            # closure fires; a Qt call on a deleted C++ object crashes
            # the process rather than raising. See core/widget_life.py.
            if not widget_is_valid(self._widget):
                return
            self._drivers_ref[0] = data
            self._inventory_loading = False
            self._inventory_loaded = True
            self._update_glance(data)
            if self._refresh_btn:
                self._refresh_btn.setEnabled(True)
            if self._progress:
                self._progress.hide()
            filter_text = self._filter_edit.text() if self._filter_edit else ""
            self._populate(data, filter_text)
            if self._table_stack is not None:
                self._empty.set_variant("empty", reason="Windows returned no installed driver records. Refresh to check again.")
                self._table_stack.setCurrentIndex(0 if data else 1)
            if self._status_lbl:
                self._status_lbl.setText(self._status_summary(data))

        def on_error(err_str: str) -> None:
            if not widget_is_valid(self._widget):
                return
            self._inventory_loading = False
            self._update_glance(None, err_str)
            self._empty.set_variant("error", reason=err_str)
            self._table_stack.setCurrentIndex(1)
            if self._refresh_btn:
                self._refresh_btn.setEnabled(True)
            if self._progress:
                self._progress.hide()
            if self._status_lbl:
                self._status_lbl.setText(f"Error: {err_str}")

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        worker.signals.cancelled.connect(lambda: on_error("Driver inventory read was cancelled"))
        self._workers.append(worker)

        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            QThreadPool.globalInstance().start(worker)

    def _build_glance(self, layout):
        specs = [("Problem devices", "Has error", "Windows-reported device error codes."),
                 ("Unsigned", "Unsigned only", "Devices whose signature metadata reports unsigned."),
                 ("No driver installed", "No driver installed", "Devices Windows found without an installed driver."),
                 ("Old OEM drivers", "Old", "OEM driver packages flagged as over two years old; age alone is not a fault."),
                 ("Held AMD", None, HELD_REASON)]
        tiles = []
        for caption, flag, tip in specs:
            tile = GlanceTile(caption, tooltip=tip)
            tile.set(None, reason="Driver inventory has not been read")
            if flag:
                tile.clicked.connect(lambda f=flag: self._pick_glance_filter(f))
            tiles.append(tile)
        self._glance = GlanceStrip(tiles)
        layout.addWidget(self._glance)

    def _pick_glance_filter(self, flag):
        self._hide_pseudo_cb.setChecked(False)
        self._filter_edit.clear()
        self._flag_filter_combo.setCurrentText(flag)

    def _update_glance(self, drivers, reason=""):
        values = None if drivers is None else (
            sum(d.error_code != 0 for d in drivers),
            sum(not d.signed and "No driver installed" not in d.flags for d in drivers),
            sum("No driver installed" in d.flags for d in drivers),
            sum("Old" in d.flags and bool(published_name_for(d.inf_name)) for d in drivers),
            sum(is_held_driver(d) for d in drivers))
        for index, tile in enumerate(self._glance.tiles):
            value = None if values is None else values[index]
            tile.set(value, sub="Inventory devices", reason=reason,
                     severity="warning" if value and index < 3 else "info")
            if value is None:
                tile.sub.setText("Inventory unavailable")









    _FLAG_EXPLANATIONS = {
        "Unsigned": "This driver's publisher could not be verified by "
                    "Windows. It may still work fine, but an unsigned "
                    "driver is a common vector for malware pretending to "
                    "be a hardware driver.",
        "Error": "Windows reports a problem with this device right now -- "
                "see the exact error text in the Status column for what "
                "it is.",
        "Old": "This driver has not been updated in over two years. Many "
              "devices work fine on an old driver forever, but graphics, "
              "network and storage controllers benefit most from staying "
              "current.",
        "date unreadable": "Windows reported a driver date this app could "
                          "not parse -- not necessarily a problem, just "
                          "an unusual value.",
        "No driver installed": "Windows found this device but has no "
                              "driver for it at all -- it will not work "
                              "until one is installed.",
        "Driver Version Mismatch": "This device's hardware ID is claimed "
                             "by more than one installed driver package, "
                             "and they genuinely disagree -- different "
                             "version, date, publisher or signed state. "
                             "For example a generic driver and a vendor "
                             "one both bound to it, or one instance left "
                             "behind on an older package than its "
                             "otherwise-identical siblings. Worth a look "
                             "in Device Manager.",
    }

    def _explain_flags(self, flags: str) -> str:
        matched = [text for key, text in self._FLAG_EXPLANATIONS.items()
                  if key in flags]
        return "\n\n".join(matched) if matched else (
            "This driver has a flag this app doesn't have an explanation for yet.")

    def _show_flag_explanation(self, flags: str) -> None:
        QMessageBox.information(self._widget, "Why does this matter?",
                                self._explain_flags(flags))

    def _show_info_with_link(self, title: str, html_text: str) -> None:
        """QMessageBox.information's plain text is neither clickable nor
        selectable -- a URL inside it is inert pixels a user can't open
        OR copy, which defeats the entire point of a "go download it
        yourself" message. Builds the box directly instead (rather than
        the static convenience method) as rich text, with its internal
        label set to actually open links and allow selection. html_text
        must already be HTML-safe -- callers html.escape() any dynamic
        text (device names, versions) before embedding it."""
        box = QMessageBox(self._widget)
        box.setWindowTitle(title)
        box.setTextFormat(Qt.TextFormat.RichText)
        box.setText(html_text)
        label = box.findChild(QLabel)
        if label is not None:
            label.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
                | Qt.TextInteractionFlag.LinksAccessibleByMouse)
            label.setOpenExternalLinks(True)
        box.exec()

    def _refresh_status_cells_for_devices(self, devices: List[DriverInfo]) -> None:
        """The bulk-check/bulk-install equivalent of
        _refresh_status_cell_for_device -- calling that once per device
        in a loop (as both the check-all and bulk-install completion
        handlers originally did) is what the user reported as "keeps
        refreshing": QTableWidget re-sorts itself on EVERY setItem() call
        while sorting is enabled, so 100+ back-to-back single-cell
        updates visibly reshuffled and re-sorted the whole table that
        many times in a row. Disabling sorting for the duration of the
        whole batch (a well-known Qt pattern for exactly this) and
        re-enabling it once at the end fixes it -- the final
        setSortingEnabled(True) re-sorts ONCE, not once per row."""
        if self._table is None:
            return
        self._table.setSortingEnabled(False)
        try:
            for driver in devices:
                self._refresh_status_cell_for_device(driver.device_id, driver)
        finally:
            self._table.setSortingEnabled(True)

    def _refresh_status_cell_for_device(self, device_id: str, driver: DriverInfo) -> None:
        """Updates just the Update Status cell for one row, right after a
        check or install completes -- never a full _populate() rebuild
        for a one-row change (that would also re-run the filter/sort and
        drop the user's current selection). Finds the row by device_id
        the same way _row_dedup_key does, since a table position isn't
        reliable after sorting."""
        if self._table is None or not device_id:
            return
        status_col = len(COLUMNS) - 1
        for r in range(self._table.rowCount()):
            item0 = self._table.item(r, 0)
            if item0 is None:
                continue
            group = item0.data(Qt.ItemDataRole.UserRole + 1)
            in_group = isinstance(group, DriverGroup) and device_id in group.device_ids
            if item0.data(Qt.ItemDataRole.UserRole) == device_id or in_group:
                text = (HELD_STATUS if is_held_driver(driver) else
                        update_history.status_label(driver.version, update_history.get(device_id)))
                item = centered_item(text)
                _style_status_cell(item, text)
                self._table.setItem(r, status_col, item)
                return

    def _reread_driver_version(self, driver: DriverInfo) -> Optional[str]:
        """A cheap, SINGLE-CLASS re-query right after installing a vendor
        update, so update_history can record what Windows now reports
        without paying for this app's full chunked driver sweep (which
        exists specifically because one class's WMI query can itself run
        up to ~30s). Called from a Worker's own function, never from a
        result/error callback -- those run on the UI thread, and this is
        exactly the kind of blocking call this module already backgrounds
        everywhere else. None (never raises) if the class query fails or
        the device isn't found in its own result."""
        from modules.driver_manager.driver_reader import _fetch_drivers_for_class, DriverReadError
        try:
            fresh = _fetch_drivers_for_class(driver.driver_class, old_threshold_days=730)
        except DriverReadError as exc:
            logger.warning("driver_module: could not re-read driver version "
                           "for %s after install: %s", driver.device_name, exc)
            return None
        for d in fresh:
            if d.device_id == driver.device_id:
                return d.version
        return None

    def _reread_driver_inf(self, driver: DriverInfo) -> Optional[str]:
        """The published INF (oemNN.inf) the device uses NOW, or None when it
        could not be read. Worker thread only, like _reread_driver_version."""
        from modules.driver_manager.driver_reader import _fetch_drivers_for_class, DriverReadError
        try:
            fresh = _fetch_drivers_for_class(driver.driver_class, old_threshold_days=730)
        except DriverReadError as exc:
            logger.warning("driver_module: could not re-read the driver of %s "
                           "after a rollback: %s", driver.device_name, exc)
            return None
        for d in fresh:
            if d.device_id == driver.device_id:
                return d.inf_name or None
        return None
























    def _resolve_driver_for_row(self, row: int) -> Optional[DriverInfo]:
        """The row's real `DriverInfo`, resolved the same way
        `_on_context_menu` always has -- Task 36: `device_name` is not
        unique (several distinct physical devices commonly share a
        generic name, e.g. multiple "USB Root Hub" entries), so this
        keys on `device_id` via `_row_dedup_key`/`_dedup_key`, never on
        the visible name alone. Shared by the context menu and the
        double-click handler so the two can never resolve a click on the
        same row to two different devices."""
        name_item = self._table.item(row, 0)
        if name_item is None:
            return None
        row_key = _row_dedup_key(name_item)
        return next((d for d in self._drivers_ref[0]
                    if _dedup_key(d) == row_key), None)

    def _group_for_row(self, row: int) -> Optional[DriverGroup]:
        item0 = self._table.item(row, 0)
        group = item0.data(Qt.ItemDataRole.UserRole + 1) if item0 else None
        return group if isinstance(group, DriverGroup) else None

    def _on_cell_double_clicked(self, row: int, _column: int) -> None:
        group = self._group_for_row(row)
        if group is not None and group.count > 1:
            self._show_group_instances(group)
            return
        self._show_driver_details(self._resolve_driver_for_row(row))

    def _show_group_instances(self, group: DriverGroup) -> None:
        from modules.driver_manager.driver_instances_dialog import DriverInstancesDialog
        DriverInstancesDialog(group, parent=self._widget).exec()

    def _show_driver_details(self, driver: Optional[DriverInfo]) -> None:
        if driver is None:
            return
        from modules.driver_manager.driver_detail_dialog import DriverDetailDialog
        # reliability_records is omitted (defaults to None): this module
        # never actually fetches Reliability Monitor data -- see Task 10's
        # documented scope decision in driver_detail_dialog.py's module
        # docstring. None tells the dialog "we never looked", distinct
        # from a real, empty search result.
        dlg = DriverDetailDialog(driver, parent=self._widget)
        dlg.exec()

    def _on_context_menu(self, pos) -> None:
        index = self._table.indexAt(pos)
        if not index.isValid():
            return
        row = index.row()
        name_item = self._table.item(row, 0)
        # Task 36: device_name is not unique -- resolve by device_id (via
        # the same key driver_reader._dedup_key computes), not by name, or
        # two rows sharing a generic name ("USB Root Hub" x N) can resolve
        # to the wrong physical device.
        driver = self._resolve_driver_for_row(row)
        # The cell text of a grouped row carries a "x32" suffix; the real
        # name is what belongs on the clipboard and in confirmations.
        device_name = driver.device_name if driver else name_item.text()
        group = self._group_for_row(row)
        published = published_name_for(driver.inf_name) if driver else None

        menu = QMenu(self._table)
        act_copy = menu.addAction("Copy device name")
        act_copy.triggered.connect(
            lambda: QApplication.clipboard().setText(device_name))
        act_details = menu.addAction("Details...")
        act_details.setEnabled(bool(driver))
        act_details.triggered.connect(lambda: self._show_driver_details(driver))
        if group is not None and group.count > 1:
            act_instances = menu.addAction(f"Show all {group.count} devices...")
            act_instances.setToolTip("List each device represented by this grouped row. This is a read-only view; double-click a device to inspect its metadata.")
            act_instances.setStatusTip(act_instances.toolTip())
            act_instances.triggered.connect(
                lambda: self._show_group_instances(group))
        menu.addSeparator()
        act_uninstall = menu.addAction("Uninstall driver package…")
        act_uninstall.setEnabled(bool(published))
        act_uninstall.setToolTip(
            "" if published else
            "This is a driver Windows ships inline, not an installed "
            "OEM package — remove it from Device Manager instead.")
        act_uninstall.triggered.connect(
            lambda: self._do_uninstall_driver(published, device_name))
        act_export_one = menu.addAction("Export this driver…")
        act_export_one.setEnabled(bool(published))
        act_export_one.triggered.connect(
            lambda: self._export_one_driver(published))
        act_copy_hwid = menu.addAction("Copy Hardware ID")
        act_copy_hwid.setEnabled(bool(driver and driver.hardware_id))
        act_copy_hwid.triggered.connect(
            lambda: self._copy_hardware_id(driver.hardware_id if driver else ""))
        act_rollback = menu.addAction("Roll back to previous version…")
        act_rollback.setToolTip(
            "Checks whether Windows still has an older version of this "
            "driver cached in the driver store, then offers to open "
            "Device Manager to actually perform the rollback there -- "
            "this app does not perform the rollback itself.")
        act_rollback.triggered.connect(
            lambda: self._check_rollback_and_open_devmgr(driver))
        held = bool(driver) and is_held_driver(driver)
        act_check_update = menu.addAction(
            f"Check for Vendor Update -- {HELD_STATUS}" if held else "Check for Vendor Update...")
        act_check_update.setEnabled(not held)
        if held:
            act_check_update.setToolTip(HELD_REASON)
            act_check_update.setStatusTip(HELD_REASON)
        act_check_update.triggered.connect(
            lambda: self._check_for_vendor_update(driver) if driver else None)
        act_check_wu = menu.addAction(
            f"Check Windows Update -- {HELD_STATUS}" if held
            else "Check Windows Update for this Device...")
        act_check_wu.setEnabled(bool(driver and driver.hardware_id) and not held)
        act_check_wu.setToolTip(
            HELD_REASON if held else
            "Windows Update's own driver channel -- vendor-agnostic, "
            "covers hardware no vendor-specific check above exists for "
            "yet (Intel in particular distributes most of its consumer "
            "driver updates this way rather than via its own website).")
        act_check_wu.triggered.connect(
            lambda: self._check_windows_update_for_device(driver) if driver else None)
        act_undo_update = menu.addAction("Undo This Update")
        act_undo_update.setEnabled(bool(driver) and self._can_undo_update(driver))
        act_undo_update.triggered.connect(
            lambda: self._undo_this_update(driver) if driver else None)
        menu.addSeparator()
        act_cleanup = menu.addAction("Open Cleanup's Superseded Drivers panel")
        act_cleanup.triggered.connect(self._open_cleanup_driver_panel)
        if driver and driver.flags.strip():
            act_explain = menu.addAction("Why does this matter?")
            act_explain.triggered.connect(
                lambda: self._show_flag_explanation(driver.flags))
        explain_menu(menu, CONTROLS)
        menu.exec(self._table.viewport().mapToGlobal(pos))

    def _do_uninstall_driver(self, published: str, device_name: str) -> None:
        if not self.require_admin():
            return
        if not confirm_destructive(
                self._widget, "Uninstall Driver Package",
                f"Uninstall the driver package for {device_name}?",
                detail=f"Runs: pnputil /delete-driver {published} /uninstall\n"
                      f"The device may stop working until Windows finds "
                      f"another driver for it."):
            return
        # Off the UI thread: removing a package that is in use takes pnputil
        # many seconds (timeout 60 s), and the window froze for all of it.
        cmd = ["pnputil", "/delete-driver", published, "/uninstall", "/force"]
        self._status_lbl.setText(f"Removing driver package {published}…")

        def _done(result) -> None:
            if result.returncode == 0:
                msg = f"Removed driver package {published}"
            else:
                msg = f"Could not remove {published}: {result.stdout + result.stderr}"
            logger.info(msg)
            self._status_lbl.setText(msg)
            self._do_refresh()

        def _failed(err: str) -> None:
            msg = f"Could not remove {published}: {err}"
            logger.warning(msg)
            self._status_lbl.setText(msg)

        run_off_ui(
            lambda: subprocess.run(
                cmd, capture_output=True, text=True, timeout=60,
                creationflags=subprocess.CREATE_NO_WINDOW),
            _done, _failed, guard=self._status_lbl,
            pool=getattr(self.app, "thread_pool", None) if self.app else None)

    def _open_cleanup_driver_panel(self) -> None:
        if self.app and hasattr(self.app, "event_bus"):
            self.app.event_bus.publish(
                NAV_REQUEST_MODULE, NavRequestData(module_name="Cleanup"))
            # The Superseded Drivers panel lives on Cleanup's Large Items
            # tab -- selecting the module is what this app's existing
            # navigation event already does; switching to that specific
            # inner tab is Cleanup's own concern, not something Driver
            # Manager reaches into.

    def _backup_drivers(self) -> None:
        """Export all third-party drivers to a user-selected folder using pnputil."""
        if self._widget is None:
            return
        folder = QFileDialog.getExistingDirectory(
            self._widget, "Select Backup Folder"
        )
        if not folder:
            return
        if not confirm_destructive(
                self._widget, "Export All Drivers",
                f"Export every driver to {folder}?",
                detail="This can take a while for a lot of drivers. Progress "
                      "is shown per driver, and Cancel stops after the "
                      "current one.",
                irreversible=False):
            return
        self._backup_btn.setEnabled(False)
        self._refresh_btn.setEnabled(False)
        self._export_btn.setEnabled(False)
        self._filter_edit.setEnabled(False)
        self._cancel_backup_btn.setVisible(True)
        self._cancel_backup_btn.setEnabled(True)
        if self._status_lbl:
            self._status_lbl.setText(f"Exporting drivers to {folder}...")

        # Deduplicate exportable by published INF name so pnputil is called once per package
        seen_infs = set()
        exportable = []
        for d in self._drivers_ref[0]:
            published = published_name_for(d.inf_name)
            if published and published.lower() not in seen_infs:
                seen_infs.add(published.lower())
                exportable.append(d)
        if self._progress:
            self._progress.setRange(0, len(exportable))
            self._progress.setValue(0)
            self._progress.show()

        def do_backup(worker):
            # `exportable` is the SAME list computed above, before the
            # worker starts -- not recomputed from `self._drivers_ref[0]`
            # here, which could have been replaced by then (a refresh can
            # land mid-backup; the auto-refresh timer is not gated on a
            # backup being in progress). Recomputing risked desyncing the
            # worker's real export count from the progress bar's range.
            combined_output = []
            failures = 0
            for i, d in enumerate(exportable):
                if worker.is_cancelled:
                    combined_output.append("Cancelled.")
                    break
                published = published_name_for(d.inf_name)
                result = subprocess.run(
                    ["pnputil", "/export-driver", published, folder],
                    capture_output=True, text=True, timeout=300,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                combined_output.append(result.stdout + result.stderr)
                if result.returncode != 0:
                    failures += 1
                worker.signals.progress.emit(i + 1)
            returncode = 0 if failures == 0 else 1
            return "\n".join(combined_output), returncode

        worker = Worker(do_backup)
        worker.signals.progress.connect(self._progress.setValue)
        worker.signals.result.connect(self._on_backup_done)
        worker.signals.error.connect(self._on_backup_error)
        # Worker.run() emits `cancelled` -- never `result` or `error` -- if
        # the cancel flag is set when `do_backup` returns, even when the
        # loop noticed it and returned cleanly. Without this connection a
        # cancelled backup (via the button below, or simply navigating away
        # while one is running, since on_deactivate()/on_stop() call
        # cancel_all_workers() unconditionally) left every control disabled
        # and the progress bar frozen for the rest of the session.
        worker.signals.cancelled.connect(self._on_backup_cancelled)
        self._workers.append(worker)
        self._backup_worker = worker
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            QThreadPool.globalInstance().start(worker)

    def _on_cancel_backup(self) -> None:
        if self._backup_worker is not None:
            self._backup_worker.cancel()
        self._cancel_backup_btn.setEnabled(False)

    def _on_backup_error_line(self, stderr: str) -> str:
        if "access" in stderr.lower() and "denied" in stderr.lower():
            return "denied — this driver package needs administrator"
        return stderr.strip() or "failed for an unreported reason"

    def _on_backup_done(self, result) -> None:
        output, returncode = result
        self._reset_backup_controls()
        if returncode == 0:
            msg = "Driver backup complete — exported to selected folder."
        else:
            msg = f"Driver backup finished: {self._on_backup_error_line(output)}"
        logger.info(msg)
        if self._status_lbl:
            self._status_lbl.setText(msg)

    def _on_backup_error(self, err_str: str) -> None:
        self._reset_backup_controls()
        msg = f"Backup error: {err_str}"
        logger.info(msg)
        if self._status_lbl:
            self._status_lbl.setText(msg)

    def _on_backup_cancelled(self) -> None:
        self._reset_backup_controls()
        msg = "Driver backup cancelled."
        logger.info(msg)
        if self._status_lbl:
            self._status_lbl.setText(msg)

    def _reset_backup_controls(self) -> None:
        self._backup_btn.setEnabled(True)
        self._refresh_btn.setEnabled(True)
        self._export_btn.setEnabled(True)
        self._filter_edit.setEnabled(True)
        self._cancel_backup_btn.setVisible(False)
        self._cancel_backup_btn.setEnabled(True)
        if self._progress:
            self._progress.hide()
        self._backup_worker = None
