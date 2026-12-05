# src/modules/tweaks/tweaks_module.py
import logging
import os
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QApplication, QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout,
    QLabel, QLineEdit, QMessageBox, QProgressBar, QPushButton, QSplitter,
    QTabWidget, QTextEdit, QToolButton, QVBoxLayout, QWidget,
)


from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.widget_life import widget_is_valid
from core.worker import Worker
from modules.tweaks.tweak_engine import (
    APPLIED, NOT_APPLIED, NOT_APPLICABLE, PARTIAL, UNKNOWN, TweakEngine,
)
from modules.tweaks.os_context import get_os_context
from modules.tweaks.app_catalog import AppCatalog
from modules.tweaks.preset_manager import PresetManager
from modules.gpresult.tweak_conflicts import policy_managed_tweak_keys
from core.table_ui import set_role
from ui.error_banner import ErrorBanner
from ui.module_intro import module_intro
from modules.tweaks.tweaks_help import (
    APPS_INTRO, CONTROL_HELP, INTRO, PRESET_HELP,
)

logger = logging.getLogger(__name__)


# The widgets live in tweak_common / tweak_panels / tweak_rows /
# app_manager_tab (point 3, split huge files) and are re-exported here.
from modules.tweaks.tweak_common import (  # noqa: F401  (re-exported)
    _escape, _repolish, _set_prop, _enable_clear_button, _status_pill_severity, _risk_pill_severity, _format_steps_text, _DEFS_DIR, _CATEGORY_FILES, _STATUS_DISPLAY, _STATUS_ROLES, _FILTER_TO_STATUS, _Signals,
)
from modules.tweaks.tweak_panels import (  # noqa: F401  (re-exported)
    _ClickableKpiTile, _ReviewSelectedDialog, _DetailsPanel,
)
from modules.tweaks.tweak_rows import (  # noqa: F401  (re-exported)
    TweakRow, TweakTab,
)
from modules.tweaks.app_manager_tab import (  # noqa: F401  (re-exported)
    AppManagerTab,
)


class TweaksModule(BaseModule):
    name         = "Tweaks"
    icon         = "🧹"
    description  = "Debloater, privacy, performance, telemetry and UI tweaks."
    requires_admin = True
    group        = ModuleGroup.OPTIMIZE

    def __init__(self):
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._tab_widgets: Dict[str, TweakTab] = {}
        self._app_tab: Optional[AppManagerTab] = None
        self._applying = False
        self._engine: Optional[TweakEngine] = None
        self._preset_mgr: Optional[PresetManager] = None
        self._catalog: Optional[AppCatalog] = None
        self._progress: Optional[QProgressBar] = None
        self._log_output: Optional[QTextEdit] = None
        self._log_container: Optional[QWidget] = None
        self._log_toggle_btn: Optional[QPushButton] = None
        self._tabs: Optional[QTabWidget] = None
        self._signals = _Signals()
        self._details_panel: Optional[_DetailsPanel] = None
        self._kpi_tiles: Dict[str, _ClickableKpiTile] = {}
        self._selection_pill: Optional[QLabel] = None
        self._match_count_label: Optional[QLabel] = None
        self._filter_chips: Dict[str, QPushButton] = {}
        self._syncing_filters = False

    # ------------------------------------------------------------------
    # BaseModule lifecycle
    # ------------------------------------------------------------------

    def on_start(self, app) -> None:
        self.app = app
        self._engine = TweakEngine(backup_service=app.backup)
        self._preset_mgr = PresetManager()
        self._catalog = AppCatalog()

    def on_stop(self) -> None:
        self.cancel_all_workers()

    def on_activate(self) -> None:
        # Re-check every time the tab is opened, not just the first time — the
        # underlying registry/service/appx state can change from outside this
        # screen (a manual revert, another tool, a previous session), and a
        # stale "Applied"/"Not Applied" label is actively misleading.
        self._detect_statuses()
        self._detect_apps()

    def on_deactivate(self) -> None:
        self.cancel_all_workers()

    def get_status_info(self) -> str:
        return "Tweaks & Debloater"

    # ------------------------------------------------------------------
    # Widget
    # ------------------------------------------------------------------

    def create_widget(self) -> QWidget:
        self._widget = QWidget()
        layout = QVBoxLayout(self._widget)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        layout.addWidget(module_intro(INTRO))

        self._error_banner = ErrorBanner()
        self._error_banner.hide()
        for button in self._error_banner.findChildren(QPushButton):
            button.setToolTip("Dismiss this error message; it does not retry the operation or undo any changes.")
        layout.addWidget(self._error_banner)

        # Hero header + Clickable KPI strip
        layout.addWidget(self._build_hero_header())
        layout.addWidget(self._build_kpi_strip())

        # Preset bar + Search & filter bar
        layout.addWidget(self._build_preset_toolbar())
        layout.addWidget(self._build_search_bar())

        # Main: tabs with details panel side-by-side
        main_splitter = QSplitter(Qt.Orientation.Horizontal)

        all_tweaks: List[Dict] = []
        category_tweaks: Dict[str, List[Dict]] = {}
        for category, filename in _CATEGORY_FILES.items():
            path = os.path.join(_DEFS_DIR, filename)
            tweaks = TweakEngine.load_definitions(path)
            category_tweaks[category] = tweaks
            all_tweaks.extend(tweaks)

        # Which of these tweaks write into a Group-Policy-managed registry
        # branch (`\Policies\...`) -- a fact about the DEFINITION, computed
        # once here rather than per-row. See policy_managed_tweak_keys()'s
        # docstring for the measured real-machine count.
        try:
            policy_managed = policy_managed_tweak_keys(tweaks=all_tweaks)
        except Exception:
            logger.warning("Could not compute policy-managed tweak keys", exc_info=True)
            policy_managed = {}

        self._tabs = QTabWidget()
        for category, tweaks in category_tweaks.items():
            safety_reasons = {t["id"]: self._engine.safety_reason(t) for t in tweaks}
            tab = TweakTab(tweaks, policy_managed=policy_managed,
                           safety_reasons=safety_reasons)
            tab._category_name = category
            self._tab_widgets[category] = tab
            index = self._tabs.addTab(tab, category)
            self._tabs.setTabToolTip(index, f"{category}: review settings, select tweaks and apply with administrator rights. Disable restores recorded reversible steps; selection alone changes nothing.")
            tab.row_selected.connect(self._on_row_selected)
            tab.selection_changed.connect(self._update_selection_summary)
            tab.set_row_apply_handler(self._on_row_apply)
            tab.set_row_disable_handler(self._on_row_disable)

        config = self.app.config if self.app else None
        self._app_tab = AppManagerTab(self._catalog, config)
        # Its own Apply Changes button and the bottom bar's Apply Selected do
        # the same thing, so whichever one is pressed, what is checked happens.
        self._app_tab.apply_requested.connect(self._on_apply)
        self._app_tab.selection_changed.connect(self._update_selection_summary)
        index = self._tabs.addTab(self._app_tab, "Apps")
        self._tabs.setTabToolTip(index, APPS_INTRO)

        main_splitter.addWidget(self._tabs)

        self._details_panel = _DetailsPanel()
        self._details_panel.set_policy_managed_map(policy_managed)
        self._details_panel.set_safety_reasons(
            {t["id"]: self._engine.safety_reason(t) for t in all_tweaks})
        self._details_panel.apply_requested.connect(self._on_apply_single_tweak)
        self._details_panel.disable_requested.connect(self._on_disable_single_tweak)
        main_splitter.addWidget(self._details_panel)
        main_splitter.setSizes([720, 340])

        layout.addWidget(main_splitter, stretch=1)

        layout.addWidget(self._build_bottom_bar())
        self._signals.status_detected.connect(self._on_status_detected)
        self._signals.apps_detected.connect(self._on_apps_detected)
        for attribute, tooltip in CONTROL_HELP.items():
            getattr(self, attribute).setToolTip(tooltip)
        self._explain_tab_buttons()
        self._update_kpi_counts()
        self._update_selection_summary()
        self._filter_tweaks()
        return self._widget

    def _explain_tab_buttons(self) -> None:
        # Qt creates these scroll arrows inside the tab bar.
        for button in self._tabs.tabBar().findChildren(QToolButton):
            forward = button.objectName() == "ScrollRightButton"
            button.setToolTip("Show more category tabs to the " + ("right" if forward else "left") + "; this changes no Windows settings.")

    def _build_hero_header(self) -> QWidget:
        hero = QFrame()
        hero.setObjectName("secHeroHeader")
        layout = QHBoxLayout(hero)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(10)

        title = QLabel("Tweaks & Debloater")
        title.setObjectName("secHeroTitle")
        layout.addWidget(title)

        # What "not applicable" is being judged against — without this the
        # verdict is unfalsifiable from the user's side.
        self._os_label = QLabel(get_os_context().friendly_name)
        self._os_label.setObjectName("secPosturePill")
        self._os_label.setProperty("severity", "info")
        self._os_label.setToolTip(
            "Tweaks are checked against this Windows build, edition and "
            "architecture."
        )
        layout.addWidget(self._os_label)

        self._selection_pill = QLabel("0 selected")
        self._selection_pill.setObjectName("secPosturePill")
        self._selection_pill.setToolTip(
            "Total tweaks and app changes currently selected across all tabs; "
            "selecting does not apply changes."
        )
        layout.addWidget(self._selection_pill)

        layout.addStretch()

        self._details_toggle_btn = QPushButton("Toggle Details")
        self._details_toggle_btn.setObjectName("compactBtn")
        self._details_toggle_btn.setCheckable(True)
        self._details_toggle_btn.setChecked(True)
        self._details_toggle_btn.setToolTip(
            "Show or hide the right-hand tweak details inspector panel."
        )
        self._details_toggle_btn.toggled.connect(self._on_toggle_details)
        layout.addWidget(self._details_toggle_btn)

        self._compact_toggle_btn = QPushButton("Compact View")
        self._compact_toggle_btn.setObjectName("compactBtn")
        self._compact_toggle_btn.setCheckable(True)
        self._compact_toggle_btn.setChecked(False)
        self._compact_toggle_btn.setToolTip(
            "Switch between comfortable two-line tweak rows and compact single-line rows."
        )
        self._compact_toggle_btn.toggled.connect(self._on_toggle_compact)
        layout.addWidget(self._compact_toggle_btn)

        redetect_btn = QPushButton("Re-detect")
        redetect_btn.setObjectName("compactBtn")
        redetect_btn.setToolTip(
            "Re-scan current Windows settings and installed apps to refresh all status badges."
        )
        redetect_btn.clicked.connect(self._on_redetect)
        layout.addWidget(redetect_btn)

        return hero

    def _build_kpi_strip(self) -> QWidget:
        strip = QWidget()
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        specs = [
            ("Applied", "Applied", "green",
             "Tweaks currently detected as Applied on this PC. Click to filter by Applied; click again to show All."),
            ("Not Applied", "Not Applied", "blue",
             "Tweaks currently detected as Not Applied. Click to filter by Not Applied; click again to show All."),
            ("Partial", "Partial", "amber",
             "Tweaks where only some steps are currently in place. Click to filter by Partial; click again to show All."),
            ("Blocked / N/A", "Blocked / N/A", "red",
             "Tweaks blocked for safety or not applicable on this PC. Click to filter by Blocked / N/A; click again to show All."),
        ]
        self._kpi_tiles = {}
        for label, filter_val, accent, tip in specs:
            tile = _ClickableKpiTile(label, filter_val, accent, tip)
            tile.clicked.connect(self._on_kpi_clicked)
            self._kpi_tiles[filter_val] = tile
            layout.addWidget(tile, stretch=1)

        return strip

    def _on_kpi_clicked(self, filter_value: str) -> None:
        if self._status_filter.currentText() == filter_value:
            self._status_filter.setCurrentText("All")
        else:
            self._status_filter.setCurrentText(filter_value)

    def _on_toggle_details(self, visible: bool) -> None:
        if self._details_panel is not None:
            self._details_panel.setVisible(visible)

    def _on_toggle_compact(self, compact: bool) -> None:
        for tab in self._tab_widgets.values():
            tab.set_compact(compact)

    def _on_redetect(self) -> None:
        self._detect_statuses()
        self._detect_apps()

    def _build_search_bar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("secFilterBar")
        outer = QVBoxLayout(bar)
        outer.setContentsMargins(10, 6, 10, 6)
        outer.setSpacing(6)

        row1 = QHBoxLayout()
        row1.setContentsMargins(0, 0, 0, 0)
        row1.setSpacing(8)

        row1.addWidget(QLabel("Search:"))
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Filter tweaks by name, description, or status reason...")
        _enable_clear_button(self._search_input, "Clear the tweak search text.")
        self._search_input.textChanged.connect(self._on_search_changed)
        row1.addWidget(self._search_input, stretch=1)

        # Risk filter
        row1.addWidget(QLabel("Risk:"))
        self._risk_filter = QComboBox()
        self._risk_filter.addItems(["All", "Low", "Medium", "High"])
        self._risk_filter.currentTextChanged.connect(self._on_filter_changed)
        row1.addWidget(self._risk_filter)

        # Status filter
        row1.addWidget(QLabel("Status:"))
        self._status_filter = QComboBox()
        self._status_filter.addItems([
            "All", "Applicable", "Applied", "Not Applied", "Partial",
            "Not Applicable", "Unknown",
            "Blocked for Safety", "Blocked / N/A",
        ])
        self._status_filter.setToolTip(
            "Applicable — compatible tweaks that are not blocked for safety\n"
            "Blocked for Safety — protected services or recovered changes\n"
            "Blocked / N/A — safety-blocked or not-applicable tweaks\n"
            "Partial — some of the tweak's steps are in place\n"
            "Not Applicable — the target service, task, app or Windows version "
            "isn't on this PC, or Windows denies write access to its registry key")
        self._status_filter.currentTextChanged.connect(self._on_filter_changed)
        row1.addWidget(self._status_filter)

        self._match_count_label = QLabel("Showing 0 of 0")
        self._match_count_label.setObjectName("secSectionMeta")
        self._match_count_label.setToolTip(
            "Number of tweaks matching the current search and filter criteria across all categories."
        )
        row1.addWidget(self._match_count_label)

        reset_btn = QPushButton("Reset Filters")
        reset_btn.setObjectName("compactBtn")
        reset_btn.setToolTip(
            "Clear the search text and reset Risk and Status filters back to All."
        )
        reset_btn.clicked.connect(self._on_reset_filters)
        row1.addWidget(reset_btn)

        outer.addLayout(row1)

        # Quick-toggle filter chip strip
        chip_row = QHBoxLayout()
        chip_row.setContentsMargins(0, 0, 0, 0)
        chip_row.setSpacing(6)

        quick_label = QLabel("Quick filters:")
        quick_label.setObjectName("secSectionMeta")
        chip_row.addWidget(quick_label)

        chip_specs = [
            ("applied", "Applied",
             "Quickly toggle the Status filter to show only Applied tweaks."),
            ("not_applied", "Not Applied",
             "Quickly toggle the Status filter to show only Not Applied tweaks."),
            ("low_risk", "Low Risk",
             "Quickly toggle the Risk filter to show only Low risk tweaks."),
            ("hide_na", "Hide N/A",
             "Quickly toggle the Status filter to show only Applicable tweaks (hiding N/A and safety-blocked)."),
        ]
        self._filter_chips = {}
        for key, text, tip in chip_specs:
            chip = QPushButton(text)
            chip.setObjectName("filterChip")
            chip.setCheckable(True)
            chip.setToolTip(tip)
            chip.clicked.connect(lambda checked, k=key: self._on_chip_clicked(k, checked))
            self._filter_chips[key] = chip
            chip_row.addWidget(chip)

        chip_row.addStretch()
        outer.addLayout(chip_row)

        return bar

    def _on_chip_clicked(self, key: str, checked: bool) -> None:
        if self._syncing_filters:
            return
        self._syncing_filters = True
        try:
            if key == "applied":
                self._status_filter.setCurrentText("Applied" if checked else "All")
            elif key == "not_applied":
                self._status_filter.setCurrentText("Not Applied" if checked else "All")
            elif key == "hide_na":
                self._status_filter.setCurrentText("Applicable" if checked else "All")
            elif key == "low_risk":
                self._risk_filter.setCurrentText("Low" if checked else "All")
        finally:
            self._syncing_filters = False
        self._filter_tweaks()

    def _on_reset_filters(self) -> None:
        self._syncing_filters = True
        try:
            self._search_input.clear()
            self._risk_filter.setCurrentText("All")
            self._status_filter.setCurrentText("All")
        finally:
            self._syncing_filters = False
        self._filter_tweaks()

    def _sync_filter_indicators(self, risk_filter: str, status_filter: str) -> None:
        if self._filter_chips:
            self._syncing_filters = True
            try:
                self._filter_chips["applied"].setChecked(status_filter == "Applied")
                self._filter_chips["not_applied"].setChecked(status_filter == "Not Applied")
                self._filter_chips["hide_na"].setChecked(status_filter == "Applicable")
                self._filter_chips["low_risk"].setChecked(risk_filter == "low")
            finally:
                self._syncing_filters = False
        if self._kpi_tiles:
            for key, tile in self._kpi_tiles.items():
                tile.set_active(status_filter == key)

    def _build_preset_toolbar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("secCategoryBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(6)

        layout.addWidget(QLabel("Preset:"))
        self._preset_combo = QComboBox()
        self._preset_combo.setMinimumWidth(180)
        self._refresh_preset_combo()
        layout.addWidget(self._preset_combo)

        load_btn = QPushButton("Load")
        load_btn.setObjectName("compactBtn")
        load_btn.setToolTip(PRESET_HELP["load_btn"])
        load_btn.clicked.connect(self._on_load_preset)
        layout.addWidget(load_btn)

        save_btn = QPushButton("Save As…")
        save_btn.setObjectName("compactBtn")
        save_btn.setToolTip(PRESET_HELP["save_btn"])
        save_btn.clicked.connect(self._on_save_preset)
        layout.addWidget(save_btn)

        export_btn = QPushButton("Export…")
        export_btn.setObjectName("compactBtn")
        export_btn.setToolTip(PRESET_HELP["export_btn"])
        export_btn.clicked.connect(self._on_export_preset)
        layout.addWidget(export_btn)

        import_btn = QPushButton("Import…")
        import_btn.setObjectName("compactBtn")
        import_btn.setToolTip(PRESET_HELP["import_btn"])
        import_btn.clicked.connect(self._on_import_preset)
        layout.addWidget(import_btn)

        self._perf_tuner_nudge_lbl = QLabel(
            "Looking for what used to be Performance Tuner? Try the Performance preset above.")
        set_role(self._perf_tuner_nudge_lbl, "muted")
        layout.addWidget(self._perf_tuner_nudge_lbl)
        self._preset_combo.currentTextChanged.connect(self._update_perf_tuner_nudge)
        self._update_perf_tuner_nudge(self._preset_combo.currentText())

        layout.addStretch()

        self._select_all_global_btn = QPushButton("Select All in Tab")
        self._select_all_global_btn.setObjectName("compactBtn")
        self._select_all_global_btn.clicked.connect(self._on_select_all_tab)
        layout.addWidget(self._select_all_global_btn)

        self._deselect_all_global_btn = QPushButton("Deselect All in Tab")
        self._deselect_all_global_btn.setObjectName("compactBtn")
        self._deselect_all_global_btn.clicked.connect(self._on_deselect_all_tab)
        layout.addWidget(self._deselect_all_global_btn)

        return bar

    def _update_perf_tuner_nudge(self, current_preset_name: str) -> None:
        self._perf_tuner_nudge_lbl.setVisible(current_preset_name != "Performance")

    def _build_bottom_bar(self) -> QWidget:
        wrapper = QWidget()
        outer = QVBoxLayout(wrapper)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(6)

        # Collapsible activity log drawer
        self._log_container = QFrame()
        self._log_container.setObjectName("secPanelCard")
        log_layout = QVBoxLayout(self._log_container)
        log_layout.setContentsMargins(10, 6, 10, 6)
        log_layout.setSpacing(4)

        log_hdr = QHBoxLayout()
        log_hdr.setContentsMargins(0, 0, 0, 0)
        log_hdr.setSpacing(6)
        log_title = QLabel("Activity Log")
        log_title.setObjectName("secSectionTitle")
        log_hdr.addWidget(log_title)
        log_hdr.addStretch()

        copy_log_btn = QPushButton("Copy Log")
        copy_log_btn.setObjectName("compactBtn")
        copy_log_btn.setToolTip("Copy the activity log output to the clipboard.")
        copy_log_btn.clicked.connect(self._on_copy_log)
        log_hdr.addWidget(copy_log_btn)

        clear_log_btn = QPushButton("Clear Log")
        clear_log_btn.setObjectName("compactBtn")
        clear_log_btn.setToolTip("Clear the activity log text; this does not undo any applied tweaks.")
        clear_log_btn.clicked.connect(self._on_clear_log)
        log_hdr.addWidget(clear_log_btn)
        log_layout.addLayout(log_hdr)

        self._log_output = QTextEdit()
        self._log_output.setObjectName("tweaksLogOutput")
        self._log_output.setReadOnly(True)
        self._log_output.setMaximumHeight(110)
        self._log_output.setVisible(False)
        log_layout.addWidget(self._log_output)

        self._log_container.setVisible(False)
        outer.addWidget(self._log_container)

        # Action dock bar
        bar = QFrame()
        bar.setObjectName("secPendingBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(8)

        self._apply_btn = QPushButton("Apply Selected")
        self._apply_btn.setObjectName("secPrimaryBtn")
        self._apply_btn.clicked.connect(self._on_apply)
        layout.addWidget(self._apply_btn)

        self._review_btn = QPushButton("Review Selected…")
        self._review_btn.setObjectName("compactBtn")
        self._review_btn.setToolTip(
            "Open a summary dialog listing all selected tweaks and queued app changes before applying."
        )
        self._review_btn.clicked.connect(self._on_review_selected)
        layout.addWidget(self._review_btn)

        undo_btn = QPushButton("↩ Undo Applied Tweaks…")
        undo_btn.setObjectName("compactBtn")
        undo_btn.setToolTip(
            "Every apply here is recorded automatically. Open this to revert a "
            "previous session — this is NOT the same as the 'System Restore' "
            "module in the sidebar (that one is Windows' own OS restore points)."
        )
        undo_btn.setToolTip(undo_btn.toolTip() + "\nOnly recorded reversible steps can be restored; commands and removed app data cannot be recovered this way. Administrator rights are needed to restore system settings.")
        undo_btn.clicked.connect(self._open_restore_manager)
        layout.addWidget(undo_btn)

        self._progress = QProgressBar()
        self._progress.setToolTip("Progress through queued tweaks and app operations; a completed item may still have errors shown in the output.")
        self._progress.setVisible(False)
        self._progress.setMaximumWidth(220)
        layout.addWidget(self._progress)

        layout.addStretch()

        self._log_toggle_btn = QPushButton("Activity Log ▲")
        self._log_toggle_btn.setObjectName("compactBtn")
        self._log_toggle_btn.setCheckable(True)
        self._log_toggle_btn.setChecked(False)
        self._log_toggle_btn.setToolTip(
            "Show or hide the activity log showing apply and revert results."
        )
        self._log_toggle_btn.toggled.connect(self._set_log_expanded)
        layout.addWidget(self._log_toggle_btn)

        outer.addWidget(bar)
        return wrapper

    def _set_log_expanded(self, expanded: bool) -> None:
        if self._log_container is not None:
            self._log_container.setVisible(expanded)
        if self._log_output is not None:
            self._log_output.setVisible(expanded)
        if self._log_toggle_btn is not None:
            self._log_toggle_btn.blockSignals(True)
            self._log_toggle_btn.setChecked(expanded)
            self._log_toggle_btn.setText("Activity Log ▼" if expanded else "Activity Log ▲")
            self._log_toggle_btn.blockSignals(False)

    def _on_copy_log(self) -> None:
        if self._log_output is not None:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(self._log_output.toPlainText())

    def _on_clear_log(self) -> None:
        if self._log_output is not None:
            self._log_output.clear()

    def _on_review_selected(self) -> None:
        by_cat = {cat: tab.selected_tweaks() for cat, tab in self._tab_widgets.items()}
        app_changes = (self._app_tab.queued_changes() if self._app_tab
                       else {"remove": [], "remove_winget": [], "install": []})
        dlg = _ReviewSelectedDialog(by_cat, app_changes, self._widget)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.apply_confirmed:
            self._on_apply()

    def _update_selection_summary(self) -> None:
        if self._selection_pill is None:
            return
        n_tweaks = sum(len(tab.selected_tweaks()) for tab in self._tab_widgets.values())
        n_apps = 0
        if self._app_tab is not None:
            ch = self._app_tab.queued_changes()
            n_apps = len(ch["remove"]) + len(ch["remove_winget"]) + len(ch["install"])
        parts = []
        if n_tweaks:
            parts.append(f"{n_tweaks} tweak{'s' if n_tweaks != 1 else ''}")
        if n_apps:
            parts.append(f"{n_apps} app{'s' if n_apps != 1 else ''}")
        if parts:
            self._selection_pill.setText(", ".join(parts) + " selected")
            _set_prop(self._selection_pill, "severity", "success")
        else:
            self._selection_pill.setText("0 selected")
            _set_prop(self._selection_pill, "severity", "")

    def _update_kpi_counts(self) -> None:
        if not self._kpi_tiles:
            return
        applied = not_applied = partial = blocked_or_na = 0
        for tab in self._tab_widgets.values():
            for row in tab._rows.values():
                if row._safety_reason or row.status == NOT_APPLICABLE:
                    blocked_or_na += 1
                elif row.status == APPLIED:
                    applied += 1
                elif row.status == NOT_APPLIED:
                    not_applied += 1
                elif row.status == PARTIAL:
                    partial += 1
        self._kpi_tiles["Applied"].set_value(applied)
        self._kpi_tiles["Not Applied"].set_value(not_applied)
        self._kpi_tiles["Partial"].set_value(partial)
        self._kpi_tiles["Blocked / N/A"].set_value(blocked_or_na)

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def _on_search_changed(self, text: str) -> None:
        self._filter_tweaks()

    def _on_filter_changed(self) -> None:
        if not self._syncing_filters:
            self._filter_tweaks()

    def _filter_tweaks(self) -> None:
        search_text = self._search_input.text().lower()
        risk_filter = self._risk_filter.currentText().lower()
        status_filter = self._status_filter.currentText()

        shown = 0
        total = 0
        for tab in self._tab_widgets.values():
            for tweak in tab._tweaks:
                row = tab._rows.get(tweak["id"])
                if row is None:
                    continue
                total += 1

                # Text match — the status reason is searchable too, so
                # "not installed" pulls up everything N/A for that reason.
                name_match = not search_text or (
                    search_text in tweak["name"].lower() or
                    search_text in tweak.get("description", "").lower() or
                    search_text in row.status_reason.lower() or
                    search_text in row._safety_reason.lower()
                )

                # Risk match
                risk_match = risk_filter == "all" or tweak.get("risk", "low") == risk_filter

                # Status match
                if status_filter == "All":
                    status_match = True
                elif status_filter == "Applicable":
                    status_match = row.status != NOT_APPLICABLE and not row._safety_reason
                elif status_filter == "Blocked for Safety":
                    status_match = bool(row._safety_reason)
                elif status_filter == "Blocked / N/A":
                    status_match = bool(row._safety_reason) or row.status == NOT_APPLICABLE
                else:
                    status_match = row.status == _FILTER_TO_STATUS.get(status_filter)

                visible = name_match and risk_match and status_match
                row.setVisible(visible)
                if visible:
                    shown += 1

        if self._match_count_label is not None:
            self._match_count_label.setText(f"Showing {shown} of {total}")
        self._sync_filter_indicators(risk_filter, status_filter)

    # ------------------------------------------------------------------
    # Row interaction
    # ------------------------------------------------------------------

    def _on_row_selected(self, tweak: Dict) -> None:
        tid = tweak.get("id")
        for tab in self._tab_widgets.values():
            if tid not in tab._rows:
                tab.set_selected_tweak(None)
        if self._details_panel is not None:
            self._details_panel.set_tweak(tweak)

    def _on_row_apply(self, row: TweakRow) -> None:
        self._on_apply_single_tweak(row.tweak)

    def _on_apply_single_tweak(self, tweak: Dict) -> None:
        if not self.app:
            return

        refusal = self._engine.safety_reason(tweak)
        if refusal:
            QMessageBox.warning(self._widget, "Tweak blocked for safety", refusal)
            return

        risk = tweak.get("risk", "low")
        if risk == "high":
            reply = QMessageBox.question(
                self._widget, "Confirm High-Risk Tweak",
                f"You're about to apply a HIGH RISK tweak:\n\n{tweak['name']}\n\n"
                "Are you sure you want to continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        rp_id = self.app.backup.create_restore_point(
            f"Single tweak: {tweak['name']}", "Tweaks")

        errors = []
        logger.info("Applying single tweak: %s", tweak.get("name", ""))
        self._set_log_expanded(True)

        def _worker_fn(worker):
            self._engine.apply_tweak(
                tweak, rp_id,
                on_error=lambda e: errors.append(e))
            return errors

        w = Worker(_worker_fn)
        w.signals.result.connect(self._on_single_apply_result)
        w.signals.error.connect(
            lambda e: self._log_output.append(f"Error: {e}")
            if widget_is_valid(self._log_output) else None
        )
        self._workers.append(w)
        self.app.thread_pool.start(w)

    def _on_single_apply_result(self, errors: list) -> None:
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._log_output):
            if errors:
                for e in errors:
                    self._log_output.append(f"⚠ {e}")
            else:
                self._log_output.append("✅ Tweak applied successfully.")
        logger.info("Single tweak applied: %d error(s)", len(errors))
        self._detect_statuses()

    def _on_row_disable(self, row: TweakRow) -> None:
        self._on_disable_single_tweak(row.tweak)

    def _on_disable_single_tweak(self, tweak: Dict) -> None:
        """Revert one applied tweak back to its pre-apply state, without touching
        anything else — the per-row 'Disable' button. Uses BackupService.revert_tweak(),
        which targets just this tweak's most recent applied steps, unlike
        restore_point()/the Restore Manager dialog which undo a whole session.

        No confirmation dialog, by design (2026-08-16): this only ever restores a
        previously-recorded before-value — the same trust level as "Apply" already
        gets for low/medium risk tweaks, which also don't confirm."""
        if not self.app:
            return

        logger.info("Disabling single tweak: %s", tweak.get("name", ""))
        self._set_log_expanded(True)

        def _worker_fn(worker):
            return self.app.backup.revert_tweak(tweak["id"])

        w = Worker(_worker_fn)
        w.signals.result.connect(self._on_single_disable_result)
        w.signals.error.connect(
            lambda e: self._log_output.append(f"Error: {e}")
            if widget_is_valid(self._log_output) else None
        )
        self._workers.append(w)
        self.app.thread_pool.start(w)

    def _on_single_disable_result(self, result) -> None:
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._log_output):
            if result.success:
                self._log_output.append("✅ Tweak disabled (reverted).")
            elif result.partial:
                self._log_output.append(
                    f"⚠ Partially reverted — {len(result.failed_steps)} step(s) failed.")
                for e in result.errors:
                    self._log_output.append(f"⚠ {e}")
            else:
                self._log_output.append("❌ Could not disable this tweak.")
                for e in result.errors:
                    self._log_output.append(f"⚠ {e}")
        logger.info("Single tweak disable: success=%s partial=%s failed=%d",
                   result.success, result.partial, len(result.failed_steps))
        self._detect_statuses()

    # ------------------------------------------------------------------
    # Preset actions
    # ------------------------------------------------------------------

    def _refresh_preset_combo(self) -> None:
        if not self._preset_mgr:
            return
        self._preset_combo.clear()
        for p in self._preset_mgr.list_presets():
            self._preset_combo.addItem(p["name"])

    def _on_load_preset(self) -> None:
        name = self._preset_combo.currentText()
        if not name or not self._preset_mgr:
            return
        try:
            preset = self._preset_mgr.load_preset(name)
        except KeyError as e:
            self._error_banner.set_error(f"Preset: {e}")
            return
        tweaks = preset.get("tweaks", {})
        for category, tab in self._tab_widgets.items():
            key = category.lower().replace(" ", "_")
            ids = tweaks.get(key, [])
            if not ids:
                ids = tweaks.get(category, [])
            # Expand wildcard ["*"] — means "all tweak IDs in this category"
            if ids == ["*"]:
                ids = [t["id"] for t in tab._tweaks]
            tab.apply_preset(ids)

    def _on_save_preset(self) -> None:
        from PyQt6.QtWidgets import QInputDialog
        name, ok = QInputDialog.getText(
            self._widget, "Save Preset", "Preset name:")
        if not ok or not name.strip():
            return
        data = {
            "name": name.strip(), "version": 1,
            "tweaks": {cat: tab.current_state()
                       for cat, tab in self._tab_widgets.items()},
            "apps": {"remove": [], "install": [], "protected": []}
        }
        self._preset_mgr.save_preset(name.strip(), data)
        self._refresh_preset_combo()
        # _refresh_preset_combo() clears+repopulates the combo, which resets
        # currentIndex to 0 (the first builtin) — reselect the preset we just saved
        # so the UI doesn't silently jump to showing an unrelated preset.
        self._preset_combo.setCurrentText(name.strip())

    def _on_export_preset(self) -> None:
        name = self._preset_combo.currentText()
        if not name:
            return
        path, _ = QFileDialog.getSaveFileName(
            self._widget, "Export Preset", f"{name}.json",
            "JSON (*.json);;ZIP (*.zip)")
        if path:
            self._preset_mgr.export_preset(name, path)

    def _on_import_preset(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self._widget, "Import Preset", "",
            "Preset files (*.json *.zip)")
        if path:
            try:
                name = self._preset_mgr.import_preset(path)
                self._refresh_preset_combo()
                QMessageBox.information(
                    self._widget, "Import", f"Preset '{name}' imported.")
            except Exception as e:
                self._error_banner.set_error(f"Import failed: {e}")

    def _open_restore_manager(self) -> None:
        """Open the app's own change-history/undo dialog (Tools ▸ Restore Manager
        uses the same dialog). Kept as a local import to match main_window.py's
        lazy-import pattern for this dialog."""
        from ui.restore_manager import RestoreManagerDialog
        RestoreManagerDialog(self.app, self._widget).exec()

    def _on_select_all_tab(self) -> None:
        idx = self._tabs.currentIndex()
        tab_widgets = list(self._tab_widgets.values())
        if 0 <= idx < len(tab_widgets):
            tab_widgets[idx].select_all()

    def _on_deselect_all_tab(self) -> None:
        idx = self._tabs.currentIndex()
        tab_widgets = list(self._tab_widgets.values())
        if 0 <= idx < len(tab_widgets):
            tab_widgets[idx].deselect_all()

    # ------------------------------------------------------------------
    # Apply
    # ------------------------------------------------------------------

    def _warn_nothing_selected(self) -> None:
        QMessageBox.information(
            self._widget, "Nothing selected",
            "Check at least one tweak, or an app to install or "
            "remove in the Apps tab.")

    def _confirm_app_changes(self, changes: Dict[str, list]) -> bool:
        """Removing somebody's applications is not a one-click thing.

        Installs are listed too, because winget will go and fetch
        them; the question is the same one either way -- is this
        actually what you meant to check.
        """
        lines = []
        if changes["remove"]:
            lines.append("Remove (Windows Store packages):")
            lines += [f"    {pkg}" for pkg in changes["remove"]]
        if changes.get("remove_winget"):
            lines.append("Uninstall (installed programs):")
            lines += [f"    {app}" for app in changes["remove_winget"]]
        if changes["install"]:
            lines.append("Install:")
            lines += [f"    {wid}" for wid in changes["install"]]
        answer = QMessageBox.question(
            self._widget, "Apply app changes?",
            "\n".join(lines),
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return answer == QMessageBox.StandardButton.Yes

    def _confirm_high_risk_tweaks(self, tweaks: List[Dict]) -> bool:
        """Give bulk apply the same high-risk guard as a single row."""
        high_risk = [t for t in tweaks if t.get("risk") == "high"]
        if not high_risk:
            return True
        names = [f"  • {t.get('name', t.get('id', 'Unnamed tweak'))}"
                 for t in high_risk[:12]]
        if len(high_risk) > 12:
            names.append(f"  • ...and {len(high_risk) - 12} more")
        reply = QMessageBox.question(
            self._widget, "Confirm High-Risk Tweaks",
            f"{len(high_risk)} selected tweak(s) are marked HIGH RISK:\n\n"
            + "\n".join(names)
            + "\n\nThese changes can reduce security or stability. Apply them?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return reply == QMessageBox.StandardButton.Yes

    def _on_apply(self) -> None:
        """Apply everything that is checked -- tweaks AND apps.

        The Apps tab is a tab of `self._tabs` but was never in
        `self._tab_widgets`, which is the only thing this used to
        look at. So anything checked there was invisible here, and
        the answer to pressing Apply Selected with two apps ticked
        was "Check at least one tweak to apply."
        """
        if self._applying:
            # Reported as "could not install Mozilla.Firefox" while Firefox
            # was installing perfectly well: a second Apply started a second
            # winget, winget will not run twice at once, and the second one's
            # refusal was reported as the outcome. The bottom bar's button was
            # disabled during a run and the Apps tab's own button was not, so
            # that was the way back in.
            logger.info("Tweaks: apply already running; ignoring the request")
            return

        tweaks_to_apply = []
        for tab in self._tab_widgets.values():
            tweaks_to_apply.extend(tab.selected_tweaks())

        app_changes = (self._app_tab.queued_changes() if self._app_tab
                       else {"remove": [], "remove_winget": [],
                             "install": []})
        has_apps = bool(app_changes["remove"] or app_changes["remove_winget"]
                        or app_changes["install"])

        if not tweaks_to_apply and not has_apps:
            self._warn_nothing_selected()
            return

        blocked = [(t, self._engine.safety_reason(t)) for t in tweaks_to_apply]
        blocked = [(t, reason) for t, reason in blocked if reason]
        if blocked:
            QMessageBox.warning(self._widget, "Tweaks blocked for safety",
                                "\n\n".join(f"{t['name']}: {reason}" for t, reason in blocked))
            return

        if has_apps and not self._confirm_app_changes(app_changes):
            return

        if not self._confirm_high_risk_tweaks(tweaks_to_apply):
            return

        if not self.app:
            return

        rp_id = self.app.backup.create_restore_point(
            "Tweaks session", "Tweaks")

        self._applying = True
        self._apply_btn.setEnabled(False)
        if self._app_tab is not None:
            self._app_tab.set_applying(True)
        total = (len(tweaks_to_apply) + len(app_changes["remove"])
                 + len(app_changes["remove_winget"])
                 + len(app_changes["install"]))
        self._progress.setMaximum(total)
        self._progress.setValue(0)
        self._progress.setVisible(True)
        self._log_output.clear()
        self._set_log_expanded(True)
        errors = []

        logger.info("Tweaks: applying %d tweak(s), %d package removal(s), "
                    "%d app uninstall(s), %d install(s)",
                    len(tweaks_to_apply), len(app_changes["remove"]),
                    len(app_changes["remove_winget"]),
                    len(app_changes["install"]))

        def _worker_fn(worker):
            done = 0
            for tweak in tweaks_to_apply:
                if worker.is_cancelled:
                    return errors
                logger.info("Applying tweak: %s",
                            tweak.get("name", tweak.get("id", "")))
                self._engine.apply_tweak(
                    tweak, rp_id,
                    on_error=lambda e: errors.append(e))
                done += 1
                worker.signals.progress.emit(done)

            # Apps. The catalog has done this work all along; what
            # was missing was anything calling it.
            for pkg in app_changes["remove"]:
                if worker.is_cancelled:
                    return errors
                logger.info("Removing package: %s", pkg)
                if not self._catalog.remove_appx(
                        pkg, on_output=lambda line: logger.info(
                            "  %s", line)):
                    errors.append(f"Could not remove {pkg}")
                done += 1
                worker.signals.progress.emit(done)

            # Desktop apps. A different command entirely: an ordinary
            # program is not removable by Remove-AppxPackage.
            for app_id in app_changes["remove_winget"]:
                if worker.is_cancelled:
                    return errors
                logger.info("Uninstalling app: %s", app_id)
                if not self._catalog.remove_app_winget(
                        app_id, on_output=lambda line: logger.info(
                            "  %s", line),
                        is_cancelled=lambda: worker.is_cancelled):
                    errors.append(f"Could not remove {app_id}")
                done += 1
                worker.signals.progress.emit(done)

            for winget_id in app_changes["install"]:
                if worker.is_cancelled:
                    return errors
                logger.info("Installing: %s", winget_id)
                if not self._catalog.install_app(
                        winget_id, on_output=lambda line: logger.info(
                            "  %s", line),
                        is_cancelled=lambda: worker.is_cancelled):
                    errors.append(f"Could not install {winget_id}")
                done += 1
                worker.signals.progress.emit(done)
            return errors

        w = Worker(_worker_fn)
        w.signals.progress.connect(
            lambda v: self._progress.setValue(v)
            if widget_is_valid(self._progress) else None
        )
        w.signals.result.connect(self._on_apply_result)
        w.signals.error.connect(
            lambda e: self._log_output.append(f"Error: {e}")
            if widget_is_valid(self._log_output) else None
        )
        self._workers.append(w)
        self.app.thread_pool.start(w)

    def _on_apply_result(self, errors: list) -> None:
        self._applying = False
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._apply_btn):
            self._apply_btn.setEnabled(True)
        if widget_is_valid(self._app_tab):
            self._app_tab.set_applying(False)
        if widget_is_valid(self._progress):
            self._progress.setVisible(False)
        if widget_is_valid(self._log_output):
            for e in errors:
                self._log_output.append(f"⚠ {e}")
            if not errors:
                self._log_output.append("✅ Everything applied successfully.")
        logger.info("Tweaks apply complete: %d error(s)", len(errors))
        if widget_is_valid(self._app_tab):
            self._app_tab.clear_queues()
        self._update_selection_summary()
        self._detect_statuses()

    # ------------------------------------------------------------------
    # Status detection
    # ------------------------------------------------------------------

    def _detect_statuses(self) -> None:
        if not self._engine:
            return
        all_tweaks = []
        for tab in self._tab_widgets.values():
            all_tweaks.extend(tab._tweaks)

        def _worker_fn(worker):
            def _emit(tweak, result):
                self._signals.status_detected.emit(
                    tweak["id"], result.status, result.reason)

            self._engine.detect_many(
                all_tweaks, _emit, is_cancelled=lambda: worker.is_cancelled)
            return None

        w = Worker(_worker_fn)
        self._workers.append(w)
        if self.app:
            self.app.thread_pool.start(w)

    def _on_status_detected(self, tweak_id: str, status: str, reason: str) -> None:
        if not widget_is_valid(self._widget):
            return
        for tab in self._tab_widgets.values():
            tab.set_status(tweak_id, status, reason)
        if widget_is_valid(self._details_panel):
            self._details_panel.update_status(tweak_id, status, reason)
        self._filter_tweaks()  # Re-apply status filter if needed
        self._update_tab_labels()
        self._update_kpi_counts()

    def _update_tab_labels(self) -> None:
        """Put "Network (3/45)" on the tab, counting only what is applicable —
        a category of forty tweaks where thirty do not apply to this build
        should not read as 3/40."""
        if not widget_is_valid(self._tabs):
            return
        for index in range(self._tabs.count()):
            tab = self._tabs.widget(index)
            category = getattr(tab, "_category_name", None)
            if category is None:
                continue
            counts = tab.status_counts()
            total = sum(counts.values())
            na = counts.get(NOT_APPLICABLE, 0)
            applied = counts.get(APPLIED, 0)
            live = total - na
            self._tabs.setTabText(index, f"{category} ({applied}/{live})")
            self._tabs.setTabToolTip(
                index,
                f"{applied} applied, {counts.get(PARTIAL, 0)} partial, "
                f"{counts.get(NOT_APPLIED, 0)} not applied, "
                f"{na} not applicable, {counts.get(UNKNOWN, 0)} unknown")

    # ------------------------------------------------------------------
    # App detection
    # ------------------------------------------------------------------

    def _detect_apps(self) -> None:
        if not self._catalog or not self._app_tab:
            return

        def _worker_fn(worker):
            # One `winget list` answers both questions -- which catalog
            # entries are installed, and which desktop apps can be removed.
            output = self._catalog._winget_list_output()
            installed_ids = (self._catalog._parse_winget_list(output)
                             if output else set())
            desktop = (self._catalog.desktop_apps_from(output)
                       if output else [])
            installed_appx = self._catalog.detect_installed_appx()
            return installed_ids, installed_appx, desktop

        def _on_result(result):
            installed_ids, installed_appx, desktop = result
            self._signals.apps_detected.emit(installed_ids, installed_appx,
                                             desktop)

        w = Worker(_worker_fn)
        w.signals.result.connect(_on_result)
        self._workers.append(w)
        if self.app:
            self.app.thread_pool.start(w)

    def _on_apps_detected(self, installed_ids: set, installed_appx: set,
                          desktop: list) -> None:
        if widget_is_valid(self._app_tab):
            self._app_tab.populate_installed(installed_appx)
            self._app_tab.populate_installed_desktop(desktop)
            self._app_tab.populate_installed_winget(installed_ids)
