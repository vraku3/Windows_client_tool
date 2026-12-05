"""System Health — read-only findings plus gated DISM servicing actions.

requires_admin=True, read_only_unelevated=True: matches Monitor
Control's pattern (display/DDC reads need no elevation, only audio
writes do) rather than Driver Manager's (requires_admin=False) --
System Health is fundamentally about privileged servicing operations
that happen to have a genuinely useful unelevated read-only subset,
which is the closer fit.
"""
import logging

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit, QTableWidget,
    QTableWidgetItem, QHeaderView, QGridLayout,
)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.worker import Worker
from core.semantic_colors import semantic
from core.widget_life import widget_is_valid

logger = logging.getLogger(__name__)


from modules.diagnose.help_ui import explain
from modules.system_health.help_text import INTRO, CONTROLS, HEADERS, TABS

class _ResetBaseConfirmDialog:
    """Typed-confirmation gate for Reset Base -- a checkbox is too easy
    to click through without reading; typing the literal word forces at
    least a moment's real attention."""

    def __init__(self, parent=None):
        from PyQt6.QtWidgets import QDialog, QVBoxLayout, QLabel, QLineEdit, QDialogButtonBox
        self._dialog = QDialog(parent)
        self._dialog.setWindowTitle("Reset Base — Confirm")
        lay = QVBoxLayout(self._dialog)
        lay.addWidget(QLabel(
            "This runs:\n\n"
            "  dism /Online /Cleanup-Image /StartComponentCleanup /ResetBase\n\n"
            "This PERMANENTLY removes the ability to uninstall currently "
            "installed Windows updates. A restore point will be created "
            "automatically first. This cannot be undone by this app.\n\n"
            "Type RESETBASE to continue:"
        ))
        self._confirm_field = QLineEdit()
        self._confirm_field.setToolTip("Type RESETBASE exactly to enable OK. Accepting proceeds to the restore-point gate and permanent component cleanup; this app cannot restore uninstall options for currently installed updates.")
        lay.addWidget(self._confirm_field)
        self._buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        self._ok_button = self._buttons.button(QDialogButtonBox.StandardButton.Ok)
        self._ok_button.setEnabled(False)
        self._confirm_field.textChanged.connect(
            lambda text: self._ok_button.setEnabled(text == "RESETBASE"))
        self._buttons.accepted.connect(self._dialog.accept)
        self._buttons.rejected.connect(self._dialog.reject)
        lay.addWidget(self._buttons)
        explain(self._dialog, "Reset Base permanently removes the ability to uninstall currently installed Windows updates. It needs administrator rights, a clean ScanHealth in this session, typed confirmation and successful restore-point creation; this app cannot undo it.")

    def exec(self) -> bool:
        from PyQt6.QtWidgets import QDialog
        return self._dialog.exec() == QDialog.DialogCode.Accepted


class _FixAllSafeDialog:
    """Checklist dialog for applying safe, reversible System Health remediations."""

    def __init__(self, pairs, parent=None):
        from PyQt6.QtWidgets import QDialog, QVBoxLayout, QLabel, QListWidget, QListWidgetItem, QPlainTextEdit, QCheckBox, QDialogButtonBox
        self._pairs = list(pairs)
        self._dialog = QDialog(parent)
        self._dialog.setWindowTitle("Fix All Safe — Review & Confirm")
        self._dialog.resize(620, 470)
        lay = QVBoxLayout(self._dialog)
        lay.addWidget(QLabel(
            f"Select which of the {len(self._pairs)} safe remediation action(s) to apply.\n"
            "All actions below are reversible or non-destructive local admin fixes."
        ))

        self._list = QListWidget()
        for finding, plan in self._pairs:
            item = QListWidgetItem(f"{plan.label}  —  {finding.title}")
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked)
            self._list.addItem(item)
        self._list.currentRowChanged.connect(self._on_row)
        lay.addWidget(self._list, 1)

        self._preview = QPlainTextEdit()
        self._preview.setReadOnly(True)
        self._preview.setMaximumHeight(120)
        lay.addWidget(self._preview)
        if self._pairs:
            self._list.setCurrentRow(0)

        self._restore_point_cb = QCheckBox("Create a System Restore point before applying fixes")
        self._restore_point_cb.setToolTip("Optional: takes a System Restore snapshot via Checkpoint-Computer before running repairs.")
        lay.addWidget(self._restore_point_cb)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        ok_btn = buttons.button(QDialogButtonBox.StandardButton.Ok)
        ok_btn.setText("Apply Selected Fixes")
        buttons.accepted.connect(self._dialog.accept)
        buttons.rejected.connect(self._dialog.reject)
        lay.addWidget(buttons)

    def wants_restore_point(self) -> bool:
        return bool(self._restore_point_cb.isChecked())

    def _on_row(self, row: int) -> None:
        if 0 <= row < len(self._pairs):
            _finding, plan = self._pairs[row]
            self._preview.setPlainText(f"{plan.description}\n\nCommand / Action:\n{plan.command_preview}")
        else:
            self._preview.clear()

    def selected_plans(self):
        out = []
        for idx, (_finding, plan) in enumerate(self._pairs):
            item = self._list.item(idx)
            if item is not None and item.checkState() == Qt.CheckState.Checked:
                out.append(plan)
        return out

    def exec(self) -> bool:
        from PyQt6.QtWidgets import QDialog
        return self._dialog.exec() == QDialog.DialogCode.Accepted


class SystemHealthModule(BaseModule):
    name = "System Health"
    icon = "🩺"
    description = "Servicing findings, WinSxS cleanup, and component-store health checks"
    requires_admin = True
    read_only_unelevated = True
    group = ModuleGroup.SYSTEM

    def __init__(self):
        super().__init__()
        self._last_scan_health_clean = False
        self._findings_worker = None
        self._latency_worker = None
        self._servicing_busy = False
        self._remediation_busy = False
        self._latency_loaded = False
        self._last_health_score = None
        self._diff_info = {}
        self._dismissed_ids = set()
        self._msi_devices = []
        self._score_trend = []
        self._storage_boot_tab = None
        self._crash_stability_tab = None
        self._power_thermal_tab = None

    def on_start(self, app) -> None:
        self.app = app

    def create_widget(self) -> QWidget:
        from PyQt6.QtWidgets import QTabWidget
        from modules.system_health.storage_boot_tab import StorageBootTab
        from modules.system_health.crash_stability_tab import CrashStabilityTab
        from modules.system_health.power_thermal_tab import PowerThermalTab
        outer = QWidget()
        layout = QVBoxLayout(outer)
        self._tabs = QTabWidget()
        layout.addWidget(self._tabs)

        self._storage_boot_tab = StorageBootTab()
        self._crash_stability_tab = CrashStabilityTab()
        self._power_thermal_tab = PowerThermalTab()
        self._tabs.addTab(self._build_findings_tab(), "Findings")
        self._tabs.addTab(self._build_servicing_tab(), "Servicing")
        self._tabs.addTab(self._build_latency_tab(), "Latency & Timers")
        self._tabs.addTab(self._storage_boot_tab, "Storage & Boot Health")
        self._tabs.addTab(self._crash_stability_tab, "Crash & Stability")
        self._tabs.addTab(self._power_thermal_tab, "Power & Thermal")
        self._tabs.currentChanged.connect(self._on_tab_changed)

        explain(outer, INTRO, CONTROLS, HEADERS, TABS)
        return outer

    # ── Findings tab ──────────────────────────────────────────────────

    def _build_findings_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setSpacing(6)

        toolbar = QHBoxLayout()
        self._refresh_findings_btn = QPushButton("🔄  Refresh Findings")
        self._refresh_findings_btn.clicked.connect(self._refresh_findings)
        self._findings_status_lbl = QLabel("Click Refresh Findings to check this machine")
        self._findings_status_lbl.setToolTip("Results of the latest checks, including refused or unavailable evidence where reported. No issues found means these checks found none; it is not a complete certification of PC health.")
        self._findings_status_lbl.setObjectName("muted")
        toolbar.addWidget(self._refresh_findings_btn)
        toolbar.addStretch()
        toolbar.addWidget(self._findings_status_lbl)
        lay.addLayout(toolbar)

        self._fix_finding_btn = QPushButton("🔧  Fix Selected")
        self._fix_all_safe_btn = QPushButton("⚡  Fix All Safe (0)")
        self._dismiss_finding_btn = QPushButton("👁️  Dismiss")
        self._copy_finding_btn = QPushButton("Copy finding")
        self._copy_fix_btn = QPushButton("Copy fix cmd")
        self._jump_btn = QPushButton("Open related tab")
        self._export_report_btn = QPushButton("Export Audit Report...")
        self._fix_finding_btn.setEnabled(False)
        self._fix_all_safe_btn.setEnabled(False)
        self._dismiss_finding_btn.setEnabled(False)
        self._copy_finding_btn.setEnabled(False)
        self._copy_fix_btn.setEnabled(False)
        self._jump_btn.setEnabled(False)
        self._fix_finding_btn.setToolTip("Apply the safe one-click local administrator repair for the selected finding")
        self._fix_all_safe_btn.setToolTip("Review and apply all safe, reversible one-click repairs for current findings")
        self._dismiss_finding_btn.setToolTip("Dismiss an intentional or accepted finding so it no longer lowers your Health Score (reversible)")
        self._fix_finding_btn.clicked.connect(self._fix_selected_finding)
        self._fix_all_safe_btn.clicked.connect(self._fix_all_safe)
        self._dismiss_finding_btn.clicked.connect(self._toggle_dismiss_selected)
        self._copy_finding_btn.clicked.connect(self._copy_finding)
        self._copy_fix_btn.setToolTip("Copy the recommended local administrator fix command to the clipboard")
        self._copy_fix_btn.clicked.connect(self._copy_fix_cmd)
        self._jump_btn.clicked.connect(self._jump_to_finding)
        self._export_report_btn.setToolTip("Export a standalone HTML / Markdown system health audit report")
        self._export_report_btn.clicked.connect(self._export_audit_report)
        toolbar.insertWidget(1, self._fix_finding_btn)
        toolbar.insertWidget(2, self._fix_all_safe_btn)
        toolbar.insertWidget(3, self._dismiss_finding_btn)
        toolbar.insertWidget(4, self._copy_finding_btn)
        toolbar.insertWidget(5, self._copy_fix_btn)
        toolbar.insertWidget(6, self._jump_btn)
        toolbar.insertWidget(7, self._export_report_btn)

        # Health score & baseline diff banner
        self._score_banner = QLabel("Health Score: —  ·  Run Refresh Findings to compute score & baseline diff")
        self._score_banner.setObjectName("subheading")
        lay.addWidget(self._score_banner)

        # Filter bar: Search + Severity filter pills
        filter_bar = QHBoxLayout()
        self._findings_search = QLineEdit()
        self._findings_search.setPlaceholderText("Filter findings by title, detail, or evidence…")
        self._findings_search.setToolTip("Filter findings by keyword in title, details, or evidence.")
        self._findings_search.setClearButtonEnabled(True)
        self._findings_search.textChanged.connect(self._apply_findings_filter)
        filter_bar.addWidget(self._findings_search, 1)

        self._severity_filter = "all"
        self._filter_all_btn = QPushButton("All (0)")
        self._filter_all_btn.setToolTip("Show all system health findings.")
        self._filter_errors_btn = QPushButton("Errors (0)")
        self._filter_errors_btn.setToolTip("Filter to show critical/danger errors only.")
        self._filter_warnings_btn = QPushButton("Warnings (0)")
        self._filter_warnings_btn.setToolTip("Filter to show warnings only.")
        self._filter_info_btn = QPushButton("Info (0)")
        self._filter_info_btn.setToolTip("Filter to show informational findings only.")
        self._filter_dismissed_btn = QPushButton("Dismissed (0)")
        self._filter_dismissed_btn.setToolTip("Show findings you previously dismissed/ignored so you can inspect or restore them.")

        for btn in (
            self._filter_all_btn,
            self._filter_errors_btn,
            self._filter_warnings_btn,
            self._filter_info_btn,
            self._filter_dismissed_btn,
        ):
            btn.setCheckable(True)

        self._filter_all_btn.setChecked(True)
        self._filter_all_btn.clicked.connect(lambda: self._set_severity_filter("all"))
        self._filter_errors_btn.clicked.connect(lambda: self._set_severity_filter("error"))
        self._filter_warnings_btn.clicked.connect(lambda: self._set_severity_filter("warning"))
        self._filter_info_btn.clicked.connect(lambda: self._set_severity_filter("info"))
        self._filter_dismissed_btn.clicked.connect(lambda: self._set_severity_filter("dismissed"))

        filter_bar.addWidget(self._filter_all_btn)
        filter_bar.addWidget(self._filter_errors_btn)
        filter_bar.addWidget(self._filter_warnings_btn)
        filter_bar.addWidget(self._filter_info_btn)
        filter_bar.addWidget(self._filter_dismissed_btn)
        lay.addLayout(filter_bar)

        self._findings_data = []
        self._filtered_findings = []
        self._findings_list = QListWidget()
        self._findings_list.setWordWrap(True)
        self._findings_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._findings_list.currentRowChanged.connect(self._on_finding_selected)
        self._findings_list.itemDoubleClicked.connect(lambda _item: self._jump_to_finding())

        self._finding_detail = QPlainTextEdit()
        self._finding_detail.setReadOnly(True)
        self._finding_detail.setMaximumHeight(200)
        self._finding_detail.setPlaceholderText("Select a finding to see the evidence behind it.")
        lay.addWidget(self._findings_list, 1)
        lay.addWidget(self._finding_detail)
        return tab

    # ── Latency & Timers tab ──────────────────────────────────────────

    def _build_latency_tab(self) -> QWidget:
        from PyQt6.QtWidgets import QFrame, QProgressBar, QGridLayout
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setSpacing(10)

        # Toolbar
        toolbar = QHBoxLayout()
        self._refresh_latency_btn = QPushButton("🔄  Refresh Stats")
        self._refresh_latency_btn.clicked.connect(self._refresh_latency_stats)
        self._sample_latency_btn = QPushButton("⚡  Run Latency Sample")
        self._sample_latency_btn.clicked.connect(self._run_latency_sample)
        self._cancel_latency_btn = QPushButton("Stop")
        self._cancel_latency_btn.setEnabled(False)
        self._cancel_latency_btn.clicked.connect(self._cancel_latency_sample)
        self._reset_bcd_btn = QPushButton("🔧  Reset BCD Timers")
        self._reset_bcd_btn.setToolTip("Remove custom BCD timer overrides (useplatformclock / disabledynamictick) to restore Windows TSC defaults")
        self._reset_bcd_btn.clicked.connect(self._reset_bcd_timers)
        self._copy_latency_btn = QPushButton("📋  Copy Snapshot")
        self._copy_latency_btn.setToolTip("Copy timer, BCD, PCI MSI-Mode, latency drivers, and jitter report to clipboard")
        self._copy_latency_btn.clicked.connect(self._copy_latency_snapshot)
        self._latency_progress = QProgressBar()
        self._latency_progress.setVisible(False)
        self._latency_progress.setRange(0, 100)
        self._latency_progress.setMaximumWidth(150)
        self._latency_status_lbl = QLabel("Ready to inspect kernel latency and timers.")
        self._latency_status_lbl.setObjectName("muted")

        toolbar.addWidget(self._refresh_latency_btn)
        toolbar.addWidget(self._sample_latency_btn)
        toolbar.addWidget(self._cancel_latency_btn)
        toolbar.addWidget(self._reset_bcd_btn)
        toolbar.addWidget(self._copy_latency_btn)
        toolbar.addWidget(self._latency_progress)
        toolbar.addStretch()
        toolbar.addWidget(self._latency_status_lbl)
        lay.addLayout(toolbar)

        # Stats Cards
        grid = QGridLayout()
        grid.setSpacing(8)

        # Timer Card
        card_timer = QFrame()
        card_timer.setObjectName("card")
        lay_timer = QVBoxLayout(card_timer)
        lbl_t_title = QLabel("<b>Platform Timer Resolution</b>")
        self._lbl_timer_val = QLabel("Not checked")
        self._lbl_timer_desc = QLabel("Querying NtQueryTimerResolution...")
        self._lbl_timer_desc.setWordWrap(True)
        self._lbl_timer_desc.setObjectName("muted")
        lay_timer.addWidget(lbl_t_title)
        lay_timer.addWidget(self._lbl_timer_val)
        lay_timer.addWidget(self._lbl_timer_desc)
        grid.addWidget(card_timer, 0, 0)

        # Clock Card
        card_clock = QFrame()
        card_clock.setObjectName("card")
        lay_clock = QVBoxLayout(card_clock)
        lbl_c_title = QLabel("<b>Platform Clock Source (QPC)</b>")
        self._lbl_clock_val = QLabel("Not checked")
        self._lbl_clock_desc = QLabel("Querying QueryPerformanceFrequency...")
        self._lbl_clock_desc.setWordWrap(True)
        self._lbl_clock_desc.setObjectName("muted")
        lay_clock.addWidget(lbl_c_title)
        lay_clock.addWidget(self._lbl_clock_val)
        lay_clock.addWidget(self._lbl_clock_desc)
        grid.addWidget(card_clock, 0, 1)

        # Interrupt Card
        card_dpc = QFrame()
        card_dpc.setObjectName("card")
        lay_dpc = QVBoxLayout(card_dpc)
        lbl_d_title = QLabel("<b>Interrupt & DPC Distribution</b>")
        self._lbl_dpc_val = QLabel("Not checked")
        self._lbl_dpc_desc = QLabel("Querying SystemInterruptInformation...")
        self._lbl_dpc_desc.setWordWrap(True)
        self._lbl_dpc_desc.setObjectName("muted")
        lay_dpc.addWidget(lbl_d_title)
        lay_dpc.addWidget(self._lbl_dpc_val)
        lay_dpc.addWidget(self._lbl_dpc_desc)
        grid.addWidget(card_dpc, 0, 2)

        # BCD Timer Flags Card
        card_bcd = QFrame()
        card_bcd.setObjectName("card")
        lay_bcd = QVBoxLayout(card_bcd)
        lbl_b_title = QLabel("<b>BCD Boot Timer Flags</b>")
        self._lbl_bcd_val = QLabel("Not checked")
        self._lbl_bcd_desc = QLabel("useplatformclock / disabledynamictick / tscsyncpolicy")
        self._lbl_bcd_desc.setWordWrap(True)
        self._lbl_bcd_desc.setObjectName("muted")
        lay_bcd.addWidget(lbl_b_title)
        lay_bcd.addWidget(self._lbl_bcd_val)
        lay_bcd.addWidget(self._lbl_bcd_desc)
        grid.addWidget(card_bcd, 0, 3)

        lay.addLayout(grid)

        # MSI-Mode PCI Audit Table
        msi_hdr_row = QHBoxLayout()
        lbl_msi_hdr = QLabel("<b>PCI Device MSI-Mode Interrupt Audit (GPU, NIC, NVMe, USB):</b>")
        self._msi_enable_btn = QPushButton("Enable MSI-Mode")
        self._msi_disable_btn = QPushButton("Disable MSI-Mode")
        self._msi_enable_btn.setEnabled(False)
        self._msi_disable_btn.setEnabled(False)
        self._msi_enable_btn.setToolTip("Set MSISupported=1 in the registry for the selected PCI device (reboot required)")
        self._msi_disable_btn.setToolTip("Set MSISupported=0 in the registry for the selected PCI device (reboot required)")
        self._msi_enable_btn.clicked.connect(lambda: self._set_selected_msi_mode(True))
        self._msi_disable_btn.clicked.connect(lambda: self._set_selected_msi_mode(False))
        msi_hdr_row.addWidget(lbl_msi_hdr)
        msi_hdr_row.addStretch()
        msi_hdr_row.addWidget(self._msi_enable_btn)
        msi_hdr_row.addWidget(self._msi_disable_btn)
        lay.addLayout(msi_hdr_row)
        self._msi_table = QTableWidget(0, 4)
        self._msi_table.setHorizontalHeaderLabels(["Class", "Device", "MSI-Mode", "Message Limit"])
        self._msi_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._msi_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._msi_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._msi_table.setAlternatingRowColors(True)
        self._msi_table.verticalHeader().setVisible(False)
        self._msi_table.itemSelectionChanged.connect(self._on_msi_selection_changed)
        for c in range(4):
            self._msi_table.horizontalHeader().setSectionResizeMode(c, QHeaderView.ResizeMode.Interactive)
        self._msi_table.setColumnWidth(0, 110)
        self._msi_table.setColumnWidth(1, 360)
        self._msi_table.setColumnWidth(2, 110)
        self._msi_table.setColumnWidth(3, 120)
        self._msi_table.setMaximumHeight(160)
        lay.addWidget(self._msi_table)

        # Latency-Sensitive Kernel Drivers Table
        lbl_drv_hdr = QLabel("<b>Active DPC / Latency-Sensitive Kernel Drivers (GPU, NIC, Storage, USB, Audio, Anti-Cheat):</b>")
        lay.addWidget(lbl_drv_hdr)
        self._drivers_table = QTableWidget(0, 5)
        self._drivers_table.setHorizontalHeaderLabels(["Category", "Service", "Driver File", "Version", "Date"])
        self._drivers_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._drivers_table.setAlternatingRowColors(True)
        self._drivers_table.verticalHeader().setVisible(False)
        for c in range(5):
            self._drivers_table.horizontalHeader().setSectionResizeMode(c, QHeaderView.ResizeMode.Interactive)
        self._drivers_table.setColumnWidth(0, 95)
        self._drivers_table.setColumnWidth(1, 140)
        self._drivers_table.setColumnWidth(2, 160)
        self._drivers_table.setColumnWidth(3, 140)
        self._drivers_table.setColumnWidth(4, 100)
        self._drivers_table.setMaximumHeight(150)
        lay.addWidget(self._drivers_table)

        # Latency Sample Results area
        lbl_sample_hdr = QLabel("<b>Kernel Scheduling Jitter & Micro-Stutter Analysis:</b>")
        lay.addWidget(lbl_sample_hdr)

        self._latency_out = QPlainTextEdit()
        self._latency_out.setReadOnly(True)
        self._latency_out.setPlaceholderText(
            "Click 'Run Latency Sample' to execute a calibrated high-resolution WaitableTimer microsecond jitter measurement.\n\n"
            "Reports p50 / p95 / p99 / max jitter percentiles so Windows' default tick granularity never triggers false alarms."
        )
        lay.addWidget(self._latency_out, 1)

        return tab

    def _refresh_latency_stats(self) -> None:
        self._refresh_latency_btn.setEnabled(False)
        self._latency_status_lbl.setText("Inspecting timers, BCD flags, and PCI MSI-Mode...")

        def _run(_worker):
            from modules.system_health.latency_engine import (
                audit_latency_sensitive_drivers, audit_msi_mode, diagnose_latency_health, read_bcd_timer_flags,
            )
            return diagnose_latency_health(), read_bcd_timer_flags(), audit_msi_mode(), audit_latency_sensitive_drivers()

        def _done(res):
            if not widget_is_valid(self._lbl_timer_val):
                return
            self._refresh_latency_btn.setEnabled(True)
            self._latency_loaded = True
            report, bcd, msi_devices, lat_drivers = res
            self._lbl_timer_val.setText(f"<b>{report.timer.current_resolution_ms:.3f} ms</b>")
            self._lbl_timer_desc.setText(report.timer.verdict)
            self._lbl_clock_val.setText(f"<b>{report.clock.frequency_mhz:.3f} MHz</b>")
            self._lbl_clock_desc.setText(report.clock.verdict)
            self._lbl_dpc_val.setText(f"<b>{report.interrupts.total_dpc_count:,} DPCs</b> ({report.interrupts.core_count} Cores)")
            self._lbl_dpc_desc.setText(report.interrupts.distribution_note)
            if not bcd.available:
                self._lbl_bcd_val.setText("<b>Unavailable</b>")
                self._lbl_bcd_desc.setText(bcd.reason or "Run as administrator to read BCD")
            else:
                flags = []
                if bcd.useplatformclock is not None:
                    flags.append(f"useplatformclock={bcd.useplatformclock}")
                if bcd.disabledynamictick is not None:
                    flags.append(f"disabledynamictick={bcd.disabledynamictick}")
                if bcd.tscsyncpolicy:
                    flags.append(f"tscsyncpolicy={bcd.tscsyncpolicy}")
                self._lbl_bcd_val.setText("<b>" + (", ".join(flags) if flags else "Windows Default") + "</b>")
                self._lbl_bcd_desc.setText(bcd.verdict or "No HPET/timer overrides detected in BCD.")

            self._msi_devices = list(msi_devices)
            self._msi_table.setRowCount(len(msi_devices))
            for r, dev in enumerate(msi_devices):
                self._msi_table.setItem(r, 0, QTableWidgetItem(dev.device_class))
                self._msi_table.setItem(r, 1, QTableWidgetItem(dev.device_name))
                msi_str = "Enabled" if dev.msi_supported is True else ("Disabled" if dev.msi_supported is False else "Default")
                msi_item = QTableWidgetItem(msi_str)
                if dev.msi_supported is True:
                    msi_item.setForeground(QColor(semantic("success")))
                elif dev.msi_supported is False:
                    msi_item.setForeground(QColor(semantic("warning")))
                self._msi_table.setItem(r, 2, msi_item)
                lim = str(dev.message_limit) if dev.message_limit is not None else "Auto"
                self._msi_table.setItem(r, 3, QTableWidgetItem(lim))
            self._on_msi_selection_changed()
            self._drivers_table.setRowCount(len(lat_drivers))
            for r, drv in enumerate(lat_drivers):
                self._drivers_table.setItem(r, 0, QTableWidgetItem(drv.category))
                self._drivers_table.setItem(r, 1, QTableWidgetItem(drv.service_name))
                self._drivers_table.setItem(r, 2, QTableWidgetItem(drv.file_name))
                self._drivers_table.setItem(r, 3, QTableWidgetItem(drv.version or "—"))
                self._drivers_table.setItem(r, 4, QTableWidgetItem(drv.modified_date or "—"))
            self._latency_status_lbl.setText(
                f"Updated stats · {len(msi_devices)} PCI devices · {len(lat_drivers)} latency-sensitive drivers"
            )

        def _err(msg: str):
            if widget_is_valid(self._refresh_latency_btn):
                self._refresh_latency_btn.setEnabled(True)
                self._latency_status_lbl.setText(f"Refresh failed: {msg}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(lambda: self._refresh_latency_btn.setEnabled(True) if widget_is_valid(self._refresh_latency_btn) else None)
        self._start_worker(w)

    def _copy_latency_snapshot(self) -> None:
        from PyQt6.QtWidgets import QApplication
        lines = [
            "=== SYSTEM HEALTH — LATENCY & TIMERS SNAPSHOT ===",
            f"Timer Resolution: {self._lbl_timer_val.text().replace('<b>', '').replace('</b>', '')} — {self._lbl_timer_desc.text()}",
            f"Clock Source:     {self._lbl_clock_val.text().replace('<b>', '').replace('</b>', '')} — {self._lbl_clock_desc.text()}",
            f"Interrupts/DPC:   {self._lbl_dpc_val.text().replace('<b>', '').replace('</b>', '')} — {self._lbl_dpc_desc.text()}",
            f"BCD Timer Flags:  {self._lbl_bcd_val.text().replace('<b>', '').replace('</b>', '')} — {self._lbl_bcd_desc.text()}",
        ]
        if self._msi_devices:
            lines.append("\n--- PCI MSI-Mode Audit ---")
            for d in self._msi_devices:
                st = "Enabled" if d.msi_supported is True else ("Disabled" if d.msi_supported is False else "Default")
                lines.append(f"  [{d.device_class}] {d.device_name}: {st}")
        if self._drivers_table.rowCount() > 0:
            lines.append("\n--- Active Latency-Sensitive Drivers ---")
            for r in range(self._drivers_table.rowCount()):
                vals = [self._drivers_table.item(r, c).text() if self._drivers_table.item(r, c) else "" for c in range(5)]
                lines.append(f"  [{vals[0]}] {vals[1]} ({vals[2]}) v{vals[3]} ({vals[4]})")
        sample_txt = self._latency_out.toPlainText().strip()
        if sample_txt:
            lines.append("\n" + sample_txt)
        QApplication.clipboard().setText("\n".join(lines))
        self._latency_status_lbl.setText("Copied full latency & driver snapshot to clipboard")

    def _on_msi_selection_changed(self) -> None:
        if not hasattr(self, "_msi_enable_btn"):
            return
        row = self._msi_table.currentRow()
        dev = self._msi_devices[row] if 0 <= row < len(self._msi_devices) else None
        has_path = bool(dev and getattr(dev, "instance_path", ""))
        self._msi_enable_btn.setEnabled(has_path and dev.msi_supported is not True)
        self._msi_disable_btn.setEnabled(has_path and dev.msi_supported is not False)

    def _set_selected_msi_mode(self, enabled: bool) -> None:
        row = self._msi_table.currentRow()
        dev = self._msi_devices[row] if 0 <= row < len(self._msi_devices) else None
        if dev is None or not getattr(dev, "instance_path", ""):
            return
        if not self._is_elevated():
            QMessageBox.information(
                self._tabs,
                "Administrator Required",
                "Changing PCI MSI-Mode requires Administrator privileges.",
            )
            return
        verb = "Enable" if enabled else "Disable"
        ans = QMessageBox.question(
            self._tabs,
            f"{verb} PCI MSI-Mode",
            f"{verb} Message Signaled Interrupts (MSI-Mode) for:\n\n"
            f"  {dev.device_name}\n  ({dev.instance_path})\n\n"
            "A restart is required for Windows to apply the new interrupt mode. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self._msi_enable_btn.setEnabled(False)
        self._msi_disable_btn.setEnabled(False)
        self._latency_status_lbl.setText(f"Updating MSI-Mode for {dev.device_name}...")

        def _run(_worker):
            from modules.system_health.latency_engine import set_pci_msi_mode
            return set_pci_msi_mode(dev.instance_path, enabled)

        def _done(res):
            ok, msg = res
            if not widget_is_valid(self._latency_status_lbl):
                return
            self._latency_status_lbl.setText(msg)
            if ok:
                QMessageBox.information(self._tabs, "PCI MSI-Mode Updated", msg)
                self._refresh_latency_stats()
            else:
                QMessageBox.warning(self._tabs, "PCI MSI-Mode Failed", msg)
                self._on_msi_selection_changed()

        def _err(e: str):
            if widget_is_valid(self._latency_status_lbl):
                self._latency_status_lbl.setText(f"MSI-Mode error: {e}")
                self._on_msi_selection_changed()

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        self._start_worker(w)

    def _reset_bcd_timers(self) -> None:
        if not self._is_elevated():
            QMessageBox.information(
                self._tabs,
                "Administrator Required",
                "Resetting BCD boot timer flags requires Administrator privileges.",
            )
            return
        ans = QMessageBox.question(
            self._tabs,
            "Reset BCD Timer Overrides",
            "This removes custom BCD timer overrides (useplatformclock and disabledynamictick) "
            "so Windows uses its default invariant TSC timer.\n\n"
            "Commands:\n  bcdedit /deletevalue useplatformclock\n  bcdedit /deletevalue disabledynamictick\n\n"
            "Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self._reset_bcd_btn.setEnabled(False)
        self._latency_status_lbl.setText("Resetting BCD boot timer overrides...")

        def _run(_worker):
            from modules.system_health.latency_engine import reset_bcd_timer_flags
            return reset_bcd_timer_flags()

        def _done(res):
            ok, msg = res
            if not widget_is_valid(self._reset_bcd_btn):
                return
            self._reset_bcd_btn.setEnabled(True)
            self._latency_status_lbl.setText(msg)
            if ok:
                QMessageBox.information(self._tabs, "BCD Timers Reset", msg)
                self._refresh_latency_stats()
            else:
                QMessageBox.warning(self._tabs, "BCD Reset Failed", msg)

        def _err(e: str):
            if widget_is_valid(self._reset_bcd_btn):
                self._reset_bcd_btn.setEnabled(True)
                self._latency_status_lbl.setText(f"BCD reset error: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        self._start_worker(w)

    def _cancel_latency_sample(self) -> None:
        if self._latency_worker is not None:
            self._latency_worker.cancel()
            self._cancel_latency_btn.setEnabled(False)
            self._latency_status_lbl.setText("Stopping sample...")

    def _run_latency_sample(self) -> None:
        self._sample_latency_btn.setEnabled(False)
        self._cancel_latency_btn.setEnabled(True)
        self._latency_progress.setVisible(True)
        self._latency_progress.setValue(0)
        self._latency_status_lbl.setText("Sampling kernel execution latency (High-Res WaitableTimer, 3s)...")

        def _run(worker):
            from modules.system_health.latency_engine import sample_kernel_latency
            return sample_kernel_latency(
                duration_seconds=3.0,
                callback=lambda p: worker.signals.progress.emit(p),
                is_cancelled=lambda: worker.is_cancelled,
            )

        def _reset_btns():
            self._latency_worker = None
            if widget_is_valid(self._sample_latency_btn):
                self._sample_latency_btn.setEnabled(True)
                self._cancel_latency_btn.setEnabled(False)
                self._latency_progress.setVisible(False)

        def _done(res):
            _reset_btns()
            if not widget_is_valid(self._latency_out):
                return
            self._latency_status_lbl.setText(
                f"Sample {'cancelled' if getattr(res, 'cancelled', False) else 'finished'}: "
                f"p99 {getattr(res, 'p99_us', 0.0):.1f} µs · Max {res.max_latency_us:.1f} µs"
            )
            timer_kind = "High-Resolution WaitableTimer" if getattr(res, "used_high_res_timer", False) else "OS Sleep (baseline-adjusted)"
            lines = [
                "=== KERNEL SCHEDULING JITTER & DPC LATENCY REPORT ===",
                f"Timer Backend: {timer_kind}",
                f"Duration: {res.duration_seconds}s | Total Samples: {res.samples_count:,}",
                f"Percentiles:  p50 = {getattr(res, 'p50_us', 0.0):.1f} µs  |  p95 = {getattr(res, 'p95_us', 0.0):.1f} µs  |  p99 = {getattr(res, 'p99_us', 0.0):.1f} µs",
                f"Average Jitter: {res.avg_latency_us:.1f} µs  |  Maximum Spike: {res.max_latency_us:.1f} µs",
                f"Stutter Spikes (>1000 µs): {res.stutter_spikes_1000us}  |  Severe Spikes (>2000 µs): {res.severe_spikes_2000us}",
                f"\nVerdict: {res.verdict}",
            ]
            if res.stutter_spikes_1000us > 0:
                lines.extend([
                    "\n--- Admin Troubleshooting Advice ---",
                    "• High DPC latency is commonly caused by NIC (Green Ethernet/EEE), GPU, or USB drivers.",
                    "• Check the BCD Boot Timer Flags card and PCI MSI-Mode table above.",
                    "• Check Driver Manager for recent updates or rollbacks.",
                ])
            else:
                lines.extend([
                    "\n--- System Status ---",
                    "• System responsiveness is optimal. No scheduling delays exceeding 1.0 ms were detected.",
                ])
            self._latency_out.setPlainText("\n".join(lines))

        def _err(e: str):
            _reset_btns()
            if widget_is_valid(self._latency_out):
                self._latency_status_lbl.setText("Sample failed")
                self._latency_out.setPlainText(f"Error sampling latency: {e}")

        def _cancelled():
            _reset_btns()
            if widget_is_valid(self._latency_status_lbl):
                self._latency_status_lbl.setText("Latency sample cancelled")

        w = Worker(_run)
        self._latency_worker = w
        w.signals.progress.connect(self._latency_progress.setValue)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(_cancelled)
        self._start_worker(w)

    def _start_worker(self, w: Worker, pool=None) -> None:
        self._workers.append(w)
        w.signals.finished.connect(lambda: self._workers.remove(w) if w in self._workers else None)
        target_pool = pool or (getattr(self.app, "thread_pool", None) if self.app else None)
        if target_pool is not None:
            target_pool.start(w)
        else:
            from PyQt6.QtCore import QThreadPool
            QThreadPool.globalInstance().start(w)

    def _refresh_findings(self) -> None:
        if self._findings_worker is not None:
            self._findings_worker.cancel()
        self._refresh_findings_btn.setEnabled(False)
        self._findings_status_lbl.setText("Checking (disks, services, System/Application logs, boot posture)...")

        def _run(worker):
            from modules.system_health import findings
            return findings.full_findings(is_cancelled=lambda: worker.is_cancelled)

        def _done(results):
            if not widget_is_valid(self._findings_list):
                return
            self._findings_worker = None
            self._refresh_findings_btn.setEnabled(True)
            self._findings_data = list(results)
            try:
                from modules.system_health import history as _hist
                app_data = getattr(self.app, "app_data_dir", None)
                self._dismissed_ids = _hist.load_dismissed(app_data)
            except Exception:
                logger.warning("_done: falling back after an error", exc_info=True)
                self._dismissed_ids = set()

            self._update_findings_summary(save_snapshot=True)
            self._apply_findings_filter()

        def _err(e: str):
            self._findings_worker = None
            if widget_is_valid(self._findings_list):
                self._refresh_findings_btn.setEnabled(True)
                self._findings_status_lbl.setText(f"Error: {e}")

        def _cancelled():
            self._findings_worker = None
            if widget_is_valid(self._refresh_findings_btn):
                self._refresh_findings_btn.setEnabled(True)
                self._findings_status_lbl.setText("Findings refresh cancelled")

        self._findings_worker = Worker(_run)
        self._findings_worker.signals.result.connect(_done)
        self._findings_worker.signals.error.connect(_err)
        self._findings_worker.signals.cancelled.connect(_cancelled)
        self._start_worker(self._findings_worker)

    def _active_findings(self):
        return [f for f in self._findings_data if f.id not in self._dismissed_ids]

    def _update_findings_summary(self, *, save_snapshot: bool = False) -> None:
        active = self._active_findings()
        dismissed_cnt = sum(1 for f in self._findings_data if f.id in self._dismissed_ids)

        errors = sum(1 for f in active if f.severity in ("error", "danger", "critical"))
        warnings = sum(1 for f in active if f.severity == "warning")
        infos = sum(1 for f in active if f.severity == "info")

        if hasattr(self, "_filter_all_btn"):
            self._filter_all_btn.setText(f"All ({len(active)})")
            self._filter_errors_btn.setText(f"Errors ({errors})")
            self._filter_warnings_btn.setText(f"Warnings ({warnings})")
            self._filter_info_btn.setText(f"Info ({infos})")
        if hasattr(self, "_filter_dismissed_btn"):
            self._filter_dismissed_btn.setText(f"Dismissed ({dismissed_cnt})")

        if hasattr(self, "_fix_all_safe_btn"):
            from modules.system_health.remediation import get_safe_remediations
            safe_count = len(get_safe_remediations(active))
            self._fix_all_safe_btn.setText(f"⚡  Fix All Safe ({safe_count})")
            self._fix_all_safe_btn.setEnabled(safe_count > 0 and not self._remediation_busy)

        try:
            from modules.system_health import history as _hist
            app_data = getattr(self.app, "app_data_dir", None)
            snap_path = (f"{app_data}/system_health/findings_history.json" if app_data else None)
            diff = _hist.diff_with_previous(active, path=snap_path)
            if save_snapshot:
                _hist.save_findings_snapshot(active, path=snap_path)
            score = diff["current_score"]
            self._last_health_score = score
            self._diff_info = diff
            parts = [f"Health Score: {score}/100"]
            prev = diff.get("previous_score")
            if prev is not None and prev != score:
                delta = score - prev
                parts.append(f"({'+' if delta > 0 else ''}{delta} vs last scan)")
            new_cnt = len(diff.get("new_ids") or ())
            res_cnt = len(diff.get("resolved_ids") or ())
            if new_cnt:
                parts.append(f"• {new_cnt} new")
            if res_cnt:
                parts.append(f"• {res_cnt} resolved")
            if dismissed_cnt:
                parts.append(f"• {dismissed_cnt} dismissed")
            trend = _hist.get_score_trend(path=snap_path, limit=5)
            self._score_trend = trend
            if len(trend) >= 2:
                parts.append(f"• Trend: {' → '.join(str(s) for s in trend)}")
            self._score_banner.setText("  ".join(parts))
        except Exception:
            logger.debug("Could not compute health score/diff", exc_info=True)

        summary_parts = []
        if errors:
            summary_parts.append(f"{errors} error(s)")
        if warnings:
            summary_parts.append(f"{warnings} warning(s)")
        if infos:
            summary_parts.append(f"{infos} info(s)")
        status_text = f"{len(active)} active finding(s): {', '.join(summary_parts)}" if active else "No active issues found"
        self._findings_status_lbl.setText(status_text)

    def _set_severity_filter(self, sev: str) -> None:
        self._severity_filter = sev
        if hasattr(self, "_filter_all_btn"):
            self._filter_all_btn.setChecked(sev == "all")
            self._filter_errors_btn.setChecked(sev == "error")
            self._filter_warnings_btn.setChecked(sev == "warning")
            self._filter_info_btn.setChecked(sev == "info")
        if hasattr(self, "_filter_dismissed_btn"):
            self._filter_dismissed_btn.setChecked(sev == "dismissed")
        self._apply_findings_filter()

    def _apply_findings_filter(self) -> None:
        if not widget_is_valid(self._findings_list):
            return
        query = self._findings_search.text().strip().lower() if hasattr(self, "_findings_search") else ""
        sev_filter = getattr(self, "_severity_filter", "all")

        self._filtered_findings = []
        self._findings_list.clear()

        from modules.system_health.remediation import plan_remediation
        new_ids = set(self._diff_info.get("new_ids") or ())
        for finding in self._findings_data:
            is_dismissed = finding.id in self._dismissed_ids
            if sev_filter == "dismissed":
                if not is_dismissed:
                    continue
            else:
                if is_dismissed:
                    continue
                if sev_filter == "error" and finding.severity not in ("error", "danger", "critical"):
                    continue
                if sev_filter == "warning" and finding.severity != "warning":
                    continue
                if sev_filter == "info" and finding.severity != "info":
                    continue

            if query:
                haystack = f"{finding.title} {finding.detail} {finding.evidence} {finding.jump} {getattr(finding, 'fix_cmd', '')}".lower()
                if query not in haystack:
                    continue

            self._filtered_findings.append(finding)
            if finding.severity in ("error", "danger", "critical"):
                icon = "⛔"
                color = semantic("error")
            elif finding.severity == "warning":
                icon = "⚠️"
                color = semantic("warning")
            else:
                icon = "ℹ️"
                color = semantic("info")

            plan = plan_remediation(finding)
            fix_tag = ""
            if plan is not None and not is_dismissed:
                fix_tag = "   [🔧 Auto-Fix]" if plan.safety == "safe" else "   [🔧 Fix]"
            dismissed_tag = " [DISMISSED]" if is_dismissed else ""
            new_tag = " [NEW]" if (finding.id in new_ids and not is_dismissed) else ""
            jump_suffix = f"   [→ {finding.jump}]" if finding.jump else ""
            item = QListWidgetItem(f"{icon}  {finding.title}{dismissed_tag}{new_tag}{fix_tag}{jump_suffix}\n{finding.detail}")
            item.setToolTip(finding.copy_text())
            item.setForeground(QColor(color))
            self._findings_list.addItem(item)

        if self._filtered_findings:
            self._findings_list.setCurrentRow(0)
        else:
            self._on_finding_selected(-1)

    def _current_finding(self):
        row = self._findings_list.currentRow()
        data = getattr(self, "_filtered_findings", self._findings_data)
        return data[row] if 0 <= row < len(data) else None

    def _on_finding_selected(self, _row: int) -> None:
        from modules.system_health.remediation import plan_remediation
        finding = self._current_finding()
        plan = plan_remediation(finding) if finding is not None else None
        self._copy_finding_btn.setEnabled(finding is not None)
        self._copy_fix_btn.setEnabled(bool(finding and getattr(finding, "fix_cmd", "")))
        self._jump_btn.setEnabled(bool(finding and finding.jump))
        if hasattr(self, "_fix_finding_btn"):
            self._fix_finding_btn.setEnabled(plan is not None and not self._remediation_busy)
            if plan is not None:
                self._fix_finding_btn.setToolTip(f"{plan.label}\n\n{plan.description}\n\n{plan.command_preview}")
            else:
                self._fix_finding_btn.setToolTip("No automated one-click repair available for this finding")
        if hasattr(self, "_dismiss_finding_btn"):
            self._dismiss_finding_btn.setEnabled(finding is not None)
            if finding is not None and finding.id in self._dismissed_ids:
                self._dismiss_finding_btn.setText("↩️  Restore")
                self._dismiss_finding_btn.setToolTip("Restore this dismissed finding back into active findings and Health Score")
            else:
                self._dismiss_finding_btn.setText("👁️  Dismiss")
                self._dismiss_finding_btn.setToolTip("Dismiss an intentional or accepted finding so it no longer lowers your Health Score (reversible)")
        if finding is not None:
            text = finding.copy_text()
            if plan is not None:
                badge = "SAFE AUTO-FIX" if plan.safety == "safe" else "MANUAL CONFIRM FIX"
                text += f"\n\n--- One-Click Remediation ({badge}) ---\n{plan.label}\n{plan.command_preview}"
            self._finding_detail.setPlainText(text)
        else:
            self._finding_detail.setPlainText("")

    def _toggle_dismiss_selected(self) -> None:
        from modules.system_health import history as _hist
        finding = self._current_finding()
        if finding is None:
            return
        app_data = getattr(self.app, "app_data_dir", None)
        if finding.id in self._dismissed_ids:
            self._dismissed_ids.discard(finding.id)
            if app_data:
                self._dismissed_ids = _hist.restore_finding(app_data, finding.id)
            action_msg = f"Restored finding: {finding.title}"
        else:
            self._dismissed_ids.add(finding.id)
            if app_data:
                self._dismissed_ids = _hist.dismiss_finding(app_data, finding.id)
            action_msg = f"Dismissed finding: {finding.title} (score recalculated)"
        self._update_findings_summary(save_snapshot=False)
        self._apply_findings_filter()
        self._findings_status_lbl.setText(action_msg)

    def _is_elevated(self) -> bool:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            logger.warning("_is_elevated: falling back after an error", exc_info=True)
            return False

    def _set_remediation_busy(self, busy: bool) -> None:
        self._remediation_busy = busy
        if widget_is_valid(self._refresh_findings_btn):
            self._refresh_findings_btn.setEnabled(not busy)
        if hasattr(self, "_fix_finding_btn") and widget_is_valid(self._fix_finding_btn):
            from modules.system_health.remediation import plan_remediation
            plan = plan_remediation(self._current_finding())
            self._fix_finding_btn.setEnabled((not busy) and (plan is not None))
        if hasattr(self, "_fix_all_safe_btn") and widget_is_valid(self._fix_all_safe_btn):
            from modules.system_health.remediation import get_safe_remediations
            safe_count = len(get_safe_remediations(self._active_findings()))
            self._fix_all_safe_btn.setEnabled((not busy) and safe_count > 0)

    def _fix_selected_finding(self) -> None:
        from modules.system_health.remediation import plan_remediation, execute_remediation
        if self._remediation_busy:
            return
        finding = self._current_finding()
        plan = plan_remediation(finding) if finding is not None else None
        if plan is None:
            return
        if plan.requires_admin and not self._is_elevated():
            QMessageBox.information(
                self._tabs,
                "Administrator Required",
                f"'{plan.label}' requires Administrator privileges.\n\n"
                "Please restart WinClientTool using 'Run as administrator' to apply repairs.",
            )
            return
        ans = QMessageBox.question(
            self._tabs,
            f"Confirm Repair — {plan.label}",
            f"{plan.description}\n\nAction / Command:\n{plan.command_preview}\n\nApply this fix now?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self._set_remediation_busy(True)
        self._findings_status_lbl.setText(f"Applying fix: {plan.label}...")
        self._finding_detail.setPlainText(f"Running: {plan.label}\n\n{plan.command_preview}\n")

        def _run(worker):
            return execute_remediation(plan, is_cancelled=lambda: worker.is_cancelled)

        def _done(res):
            self._set_remediation_busy(False)
            if not widget_is_valid(self._finding_detail):
                return
            app_data = getattr(self.app, "app_data_dir", None)
            if app_data:
                try:
                    from modules.system_health import history as _hist
                    cmd_first = (plan.command_preview.splitlines() or [plan.label])[0]
                    _hist.append_run(
                        app_data,
                        action=f"Fix: {plan.label}",
                        command=cmd_first,
                        returncode=res.returncode,
                        findings_count=len(self._findings_data),
                    )
                    self._refresh_servicing_history()
                except Exception:
                    logger.debug("Could not log remediation run", exc_info=True)

            status_prefix = "✓" if res.success else "✗"
            self._findings_status_lbl.setText(f"{status_prefix} {plan.label}: {res.summary}")
            self._finding_detail.setPlainText(
                f"=== {plan.label} ===\nStatus: {res.summary}\n\n{res.output or '(no output)'}"
            )
            if not res.success:
                QMessageBox.warning(self._tabs, f"Repair Failed — {plan.label}", f"{res.summary}\n\n{res.output[:600]}")
            else:
                if res.requires_reboot:
                    QMessageBox.information(
                        self._tabs,
                        "Reboot Required",
                        f"{plan.label} succeeded.\nA restart is required for this change to take full effect.",
                    )
                self._refresh_findings()

        def _err(msg: str):
            self._set_remediation_busy(False)
            if widget_is_valid(self._findings_status_lbl):
                self._findings_status_lbl.setText(f"Repair error: {msg}")
                QMessageBox.warning(self._tabs, "Repair Error", msg)

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(lambda: self._set_remediation_busy(False))
        self._start_worker(w)

    def _fix_all_safe(self) -> None:
        from modules.system_health.remediation import get_safe_remediations, execute_remediation
        if self._remediation_busy:
            return
        pairs = get_safe_remediations(self._active_findings())
        if not pairs:
            return
        if not self._is_elevated():
            QMessageBox.information(
                self._tabs,
                "Administrator Required",
                "Applying safe repairs requires Administrator privileges.\n\n"
                "Please restart WinClientTool using 'Run as administrator'.",
            )
            return
        dlg = _FixAllSafeDialog(pairs, parent=self._tabs)
        if not dlg.exec():
            return
        plans = dlg.selected_plans()
        if not plans:
            return
        make_rp = dlg.wants_restore_point()

        self._set_remediation_busy(True)
        self._findings_status_lbl.setText(f"Applying {len(plans)} safe remediation(s)...")
        self._finding_detail.setPlainText(f"Running {len(plans)} safe remediation(s)...\n")

        def _run(worker):
            outcomes = []
            if make_rp and not worker.is_cancelled:
                from modules.system_health.storage_boot_engine import create_restore_point
                from modules.system_health.remediation import RemediationPlan, RemediationResult
                ok_rp, msg_rp = create_restore_point("WinClientTool Pre-Repair Snapshot")
                rp_plan = RemediationPlan(
                    finding_id="restore_point",
                    label="Create System Restore Point",
                    description="Snapshot before batch remediation",
                    command_preview="Checkpoint-Computer",
                )
                outcomes.append((rp_plan, RemediationResult(ok_rp, msg_rp, msg_rp, 0 if ok_rp else 1)))
            for plan in plans:
                if worker.is_cancelled:
                    break
                res = execute_remediation(plan, is_cancelled=lambda: worker.is_cancelled)
                outcomes.append((plan, res))
            return outcomes

        def _done(outcomes):
            self._set_remediation_busy(False)
            if not widget_is_valid(self._finding_detail):
                return
            ok_cnt = 0
            fail_cnt = 0
            needs_reboot = False
            lines = ["=== Batch Remediation Results ==="]
            app_data = getattr(self.app, "app_data_dir", None)
            for plan, res in outcomes:
                if res.success:
                    ok_cnt += 1
                else:
                    fail_cnt += 1
                if res.requires_reboot:
                    needs_reboot = True
                mark = "✓" if res.success else "✗"
                lines.append(f"\n[{mark}] {plan.label} — {res.summary}")
                if res.output:
                    lines.append(res.output)
                if app_data:
                    try:
                        from modules.system_health import history as _hist
                        cmd_first = (plan.command_preview.splitlines() or [plan.label])[0]
                        _hist.append_run(
                            app_data,
                            action=f"Fix: {plan.label}",
                            command=cmd_first,
                            returncode=res.returncode,
                            findings_count=len(self._findings_data),
                        )
                    except Exception:
                        logger.warning("_done: importfrom() failed", exc_info=True)
            try:
                self._refresh_servicing_history()
            except Exception:
                logger.warning("_done: _refresh_servicing_history() failed", exc_info=True)
            self._finding_detail.setPlainText("\n".join(lines))
            self._findings_status_lbl.setText(
                f"Repairs finished: {ok_cnt} succeeded, {fail_cnt} failed — refreshing findings..."
            )
            if needs_reboot:
                QMessageBox.information(
                    self._tabs,
                    "Reboot Recommended",
                    f"Applied {ok_cnt} repair(s) ({fail_cnt} failed).\n"
                    "At least one change requires a restart to take full effect.",
                )
            self._refresh_findings()

        def _err(msg: str):
            self._set_remediation_busy(False)
            if widget_is_valid(self._findings_status_lbl):
                self._findings_status_lbl.setText(f"Batch repair error: {msg}")
                QMessageBox.warning(self._tabs, "Repair Error", msg)

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(lambda: self._set_remediation_busy(False))
        self._start_worker(w)

    def _copy_finding(self) -> None:
        from PyQt6.QtWidgets import QApplication
        finding = self._current_finding()
        if finding:
            QApplication.clipboard().setText(finding.copy_text())
            self._findings_status_lbl.setText("Copied finding to the clipboard")

    def _copy_fix_cmd(self) -> None:
        from PyQt6.QtWidgets import QApplication
        finding = self._current_finding()
        cmd = getattr(finding, "fix_cmd", "") if finding else ""
        if cmd:
            QApplication.clipboard().setText(cmd)
            self._findings_status_lbl.setText(f"Copied admin fix command: {cmd}")

    def _jump_to_finding(self) -> None:
        from core.events import NAV_REQUEST_MODULE, NavRequestData
        finding = self._current_finding()
        if not finding or not finding.jump:
            return
        internal = {
            "Servicing": 1,
            "Latency & Timers": 2,
            "Storage & Boot Health": 3,
            "Crash & Stability": 4,
            "Power & Thermal": 5,
        }
        if finding.jump in internal and hasattr(self, "_tabs"):
            self._tabs.setCurrentIndex(internal[finding.jump])
            return
        self.app.event_bus.publish(NAV_REQUEST_MODULE, NavRequestData(module_name=finding.jump))

    def _export_audit_report(self) -> None:
        if not self._findings_data:
            QMessageBox.information(self._tabs, "Export Report", "Run Refresh Findings first before exporting.")
            return

        from modules.system_health.report_generator import (
            render_health_report_html,
            render_health_report_markdown,
            write_health_report,
        )
        import os

        app_data = getattr(self.app, "app_data_dir", None)
        export_list = self._active_findings() or self._findings_data
        dismissed_cnt = sum(1 for f in self._findings_data if f.id in self._dismissed_ids)
        html_text = render_health_report_html(
            export_list,
            score=self._last_health_score,
            trend=self._score_trend,
            dismissed_count=dismissed_cnt,
        )
        md_text = render_health_report_markdown(
            export_list,
            score=self._last_health_score,
            trend=self._score_trend,
            dismissed_count=dismissed_cnt,
        )

        from PyQt6.QtWidgets import QApplication
        app = QApplication.instance()
        if app:
            app.clipboard().setText(md_text)

        path = write_health_report(app_data, html_text)
        if path:
            try:
                os.startfile(path)
            except Exception:
                logger.warning("Could not open health report: %s", path, exc_info=True)
            self._findings_status_lbl.setText(f"Exported to {os.path.basename(path)} (Markdown copied)")
        else:
            self._findings_status_lbl.setText("Markdown summary copied to clipboard")

    # ── Servicing tab ────────────────────────────────────────────────

    def _build_servicing_tab(self) -> QWidget:
        from core.long_op_pool import get_long_op_pool
        from modules.system_health import servicing
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setSpacing(8)

        self._servicing_out = QLabel("Ready — select a servicing or repair operation below.")
        self._servicing_out.setToolTip("Summary from the most recent servicing command. Read the full console below as well as the exit code.")
        self._servicing_out.setWordWrap(True)
        self._servicing_out.setObjectName("muted")

        btn_grid = QGridLayout()
        btn_grid.setSpacing(6)

        self._scan_health_btn = QPushButton("🔍  Check for Corruption (ScanHealth)")
        self._scan_health_btn.setToolTip(
            "Runs: dism /Online /Cleanup-Image /ScanHealth\n"
            "Checks the component store for corruption. Read-only, does not repair anything."
        )
        self._scan_health_btn.clicked.connect(self._run_scan_health)

        self._analyze_store_btn = QPushButton("📊  Analyze WinSxS Store")
        self._analyze_store_btn.setToolTip(
            "Runs: dism /Online /Cleanup-Image /AnalyzeComponentStore\n"
            "Reports actual WinSxS size, reclaimable size, and Microsoft's Cleanup Recommended verdict."
        )
        self._analyze_store_btn.clicked.connect(self._run_analyze_store)

        self._guided_repair_btn = QPushButton("🚀  Guided Repair (Scan → Restore → SFC)")
        self._guided_repair_btn.setToolTip(
            "Sequential repair workflow: runs DISM ScanHealth, runs RestoreHealth only if repairable, "
            "then runs SFC /scannow — serialized cleanly on TrustedInstaller."
        )
        self._guided_repair_btn.clicked.connect(self._run_guided_repair)

        self._component_cleanup_btn = QPushButton("🗑️  Component Cleanup")
        self._component_cleanup_btn.setToolTip(
            "Runs: dism /Online /Cleanup-Image /StartComponentCleanup\n"
            "Removes superseded Windows components from WinSxS (reclaims 2–10 GB)."
        )
        self._component_cleanup_btn.clicked.connect(self._run_component_cleanup)

        self._reset_base_btn = QPushButton("⚠️  Reset Base (permanent)")
        self._reset_base_btn.setEnabled(False)
        self._reset_base_btn.setToolTip(
            "Run Check for Corruption first, with a clean result, before Reset Base becomes available. "
            "Requires typed RESETBASE confirmation, no pending.xml, and successful restore-point creation."
        )
        self._reset_base_btn.clicked.connect(self._on_reset_base_clicked)

        self._sfc_btn = QPushButton("🩹  SFC Scan")
        self._sfc_btn.setToolTip("Runs: sfc /scannow — scans and repairs protected Windows system files.")
        self._sfc_btn.clicked.connect(self._run_sfc_scan)

        self._restore_health_btn = QPushButton("🩹  DISM RestoreHealth")
        self._restore_health_btn.setToolTip("Runs: dism /Online /Cleanup-Image /RestoreHealth — repairs component-store corruption.")
        self._restore_health_btn.clicked.connect(self._run_restore_health)

        drive = servicing.system_drive()
        self._chkdsk_btn = QPushButton(f"🩹  Schedule CHKDSK ({drive})")
        self._chkdsk_btn.setToolTip(f"Runs: chkdsk {drive} /f /r /x — schedules a full disk check on next reboot.")
        self._chkdsk_btn.clicked.connect(self._run_chkdsk_schedule)

        self._wmi_verify_btn = QPushButton("🔧  Verify WMI Repository")
        self._wmi_verify_btn.setToolTip("Runs: winmgmt /verifyrepository (offers /salvagerepository if inconsistent).")
        self._wmi_verify_btn.clicked.connect(self._run_wmi_verify)

        btn_grid.addWidget(self._scan_health_btn, 0, 0)
        btn_grid.addWidget(self._analyze_store_btn, 0, 1)
        btn_grid.addWidget(self._guided_repair_btn, 0, 2)
        btn_grid.addWidget(self._restore_health_btn, 1, 0)
        btn_grid.addWidget(self._sfc_btn, 1, 1)
        btn_grid.addWidget(self._wmi_verify_btn, 1, 2)
        btn_grid.addWidget(self._component_cleanup_btn, 2, 0)
        btn_grid.addWidget(self._chkdsk_btn, 2, 1)
        btn_grid.addWidget(self._reset_base_btn, 2, 2)
        lay.addLayout(btn_grid)

        status_row = QHBoxLayout()
        status_row.addWidget(self._servicing_out, 1)
        self._open_cbs_btn = QPushButton("📄  Open CBS Log")
        self._open_cbs_btn.setToolTip("Open the Diagnose module to inspect CBS.log / DISM.log details")
        self._open_cbs_btn.clicked.connect(self._open_cbs_in_diagnose)
        status_row.addWidget(self._open_cbs_btn)
        self._copy_servicing_btn = QPushButton("Copy console")
        self._copy_servicing_btn.clicked.connect(self._copy_servicing_console)
        status_row.addWidget(self._copy_servicing_btn)
        lay.addLayout(status_row)

        self._servicing_console = QPlainTextEdit()
        self._servicing_console.setReadOnly(True)
        self._servicing_console.setPlaceholderText("Full DISM / SFC / WMI / CHKDSK command output appears here.")
        lay.addWidget(self._servicing_console, 1)

        hist_hdr = QLabel("<b>Recent Servicing History:</b>")
        lay.addWidget(hist_hdr)
        self._servicing_hist_table = QTableWidget(0, 4)
        self._servicing_hist_table.setHorizontalHeaderLabels(["Timestamp", "Action", "Exit Code", "Command"])
        self._servicing_hist_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._servicing_hist_table.setAlternatingRowColors(True)
        self._servicing_hist_table.verticalHeader().setVisible(False)
        for c in range(4):
            self._servicing_hist_table.horizontalHeader().setSectionResizeMode(c, QHeaderView.ResizeMode.Interactive)
        self._servicing_hist_table.setColumnWidth(0, 150)
        self._servicing_hist_table.setColumnWidth(1, 150)
        self._servicing_hist_table.setColumnWidth(2, 80)
        self._servicing_hist_table.setColumnWidth(3, 380)
        self._servicing_hist_table.setMaximumHeight(130)
        lay.addWidget(self._servicing_hist_table)

        self._servicing_pool = get_long_op_pool()
        self._refresh_servicing_history()
        return tab

    def _set_servicing_busy(self, busy: bool) -> None:
        self._servicing_busy = busy
        for btn in (
            self._scan_health_btn, self._analyze_store_btn, self._guided_repair_btn,
            self._component_cleanup_btn, self._sfc_btn, self._restore_health_btn,
            self._chkdsk_btn, self._wmi_verify_btn,
        ):
            if widget_is_valid(btn):
                btn.setEnabled(not busy)
        if widget_is_valid(self._reset_base_btn):
            self._reset_base_btn.setEnabled((not busy) and self._last_scan_health_clean)

    def _set_servicing_output(self, summary: str, full_text: str = "") -> None:
        if widget_is_valid(self._servicing_out):
            self._servicing_out.setText(summary)
        if hasattr(self, "_servicing_console") and widget_is_valid(self._servicing_console):
            self._servicing_console.setPlainText(full_text or summary)

    def _open_cbs_in_diagnose(self) -> None:
        from core.events import NAV_REQUEST_MODULE, NavRequestData
        if self.app and hasattr(self.app, "event_bus"):
            self.app.event_bus.publish(NAV_REQUEST_MODULE, NavRequestData(module_name="Diagnose"))

    def _copy_servicing_console(self) -> None:
        from PyQt6.QtWidgets import QApplication
        if hasattr(self, "_servicing_console") and widget_is_valid(self._servicing_console):
            QApplication.clipboard().setText(self._servicing_console.toPlainText())

    def _refresh_servicing_history(self) -> None:
        if not hasattr(self, "_servicing_hist_table") or not widget_is_valid(self._servicing_hist_table):
            return
        try:
            from modules.system_health import history
            rows = list(reversed(history.load_history(getattr(self.app, "app_data_dir", None)) or []))[:20]
        except Exception:
            logger.warning("_refresh_servicing_history: falling back after an error", exc_info=True)
            rows = []
        self._servicing_hist_table.setRowCount(len(rows))
        for r, entry in enumerate(rows):
            self._servicing_hist_table.setItem(r, 0, QTableWidgetItem(str(entry.get("timestamp", ""))))
            self._servicing_hist_table.setItem(r, 1, QTableWidgetItem(str(entry.get("action", ""))))
            rc = entry.get("returncode", "")
            rc_item = QTableWidgetItem(str(rc))
            if rc == 0:
                rc_item.setForeground(QColor(semantic("success")))
            elif rc != "":
                rc_item.setForeground(QColor(semantic("warning")))
            self._servicing_hist_table.setItem(r, 2, rc_item)
            self._servicing_hist_table.setItem(r, 3, QTableWidgetItem(str(entry.get("command", ""))))

    def _confirm(self, title: str, text: str,
                 icon: QMessageBox.Icon = QMessageBox.Icon.Information) -> bool:
        """Shared Ok/Cancel confirm dialog (default Cancel) -- the same
        boilerplate was repeated verbatim across every servicing action
        that shows one."""
        mb = QMessageBox(self._tabs)
        mb.setWindowTitle(title)
        mb.setIcon(icon)
        mb.setText(text)
        mb.setStandardButtons(QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel)
        mb.setDefaultButton(QMessageBox.StandardButton.Cancel)
        return mb.exec() == QMessageBox.StandardButton.Ok

    def _run_scan_health(self) -> None:
        self._scan_health_btn.setEnabled(False)
        self._servicing_out.setText("Checking for corruption (can take several minutes)...")

        def _run(_worker):
            from modules.system_health import servicing
            return servicing.run_scan_health()

        def _done(result):
            if not widget_is_valid(self._scan_health_btn):
                return
            self._set_servicing_busy(False)
            from modules.dism_log import checkhealth
            verdict = checkhealth.classify(result.returncode, result.output)
            self._last_scan_health_clean = (verdict.verdict == "healthy")
            self._reset_base_btn.setEnabled(self._last_scan_health_clean)
            summary = f"ScanHealth: {verdict.verdict} (exit {result.returncode}) — {verdict.detail}"
            self._set_servicing_output(summary, f"{summary}\n\n{result.output}")
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="scan_health",
                               command=result.command, returncode=result.returncode)
            self._refresh_servicing_history()

        def _err(e: str):
            if not widget_is_valid(self._scan_health_btn):
                return
            self._last_scan_health_clean = False
            self._set_servicing_busy(False)
            self._set_servicing_output(f"Error: {e}")

        self._set_servicing_busy(True)
        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(lambda: self._set_servicing_busy(False))
        self._start_worker(w, pool=self._servicing_pool)

    def _run_analyze_store(self) -> None:
        if self._servicing_busy:
            return
        self._set_servicing_busy(True)
        self._set_servicing_output("Analyzing WinSxS Component Store (DISM /AnalyzeComponentStore)...")

        def _run(_worker):
            import subprocess
            from modules.system_health import servicing, winsxs_analyzer
            cmd = servicing.analyze_component_store_cmd()
            proc = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace", timeout=600,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            return proc.returncode, " ".join(cmd), winsxs_analyzer.parse_analyze_component_store(out)

        def _done(res):
            if not widget_is_valid(self._servicing_out):
                return
            self._set_servicing_busy(False)
            rc, cmd_str, analysis = res
            if analysis.error:
                self._set_servicing_output(f"AnalyzeComponentStore failed (exit {rc}): {analysis.error}", analysis.raw_output)
            else:
                rec = "Yes" if analysis.cleanup_recommended is True else ("No" if analysis.cleanup_recommended is False else "Unknown")
                summary = (f"WinSxS Actual: {analysis.actual_size or '?'} · Reclaimable: {analysis.reclaimable_size or '?'} "
                           f"· Cleanup Recommended: {rec}")
                self._set_servicing_output(summary, analysis.raw_output)
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="analyze_component_store",
                               command=cmd_str, returncode=rc)
            self._refresh_servicing_history()

        def _err(e: str):
            self._set_servicing_busy(False)
            self._set_servicing_output(f"Error: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(lambda: self._set_servicing_busy(False))
        self._start_worker(w, pool=self._servicing_pool)

    def _run_guided_repair(self) -> None:
        if self._servicing_busy:
            return
        if not self._confirm(
            "Guided Repair (Scan → Restore → SFC)",
            "Runs a sequential Windows repair pipeline:\n\n"
            "  1. DISM /ScanHealth\n"
            "  2. DISM /RestoreHealth (only if corruption is detected)\n"
            "  3. sfc /scannow\n\n"
            "This can take 15–30 minutes. Continue?",
        ):
            return
        self._set_servicing_busy(True)
        self._set_servicing_output("Running Guided Repair (Step 1/3: DISM ScanHealth)...")

        def _run(worker):
            from modules.system_health import servicing
            from modules.dism_log import checkhealth
            logs = []
            scan = servicing.run_scan_health()
            verdict = checkhealth.classify(scan.returncode, scan.output)
            logs.append(f"=== STEP 1: DISM ScanHealth ({verdict.verdict}, exit {scan.returncode}) ===\n{scan.output}")
            if worker.is_cancelled:
                return ("Cancelled after ScanHealth", "\n\n".join(logs), scan.returncode)
            if verdict.verdict != "healthy":
                rest = servicing.run_restore_health()
                logs.append(f"=== STEP 2: DISM RestoreHealth (exit {rest.returncode}) ===\n{rest.output}")
            else:
                logs.append("=== STEP 2: DISM RestoreHealth skipped (component store already healthy) ===")
            if worker.is_cancelled:
                return ("Cancelled before SFC", "\n\n".join(logs), 0)
            sfc = servicing.run_sfc_scan()
            logs.append(f"=== STEP 3: SFC /scannow (exit {sfc.returncode}) ===\n{sfc.output}")
            return (f"Guided Repair completed (ScanHealth: {verdict.verdict}, SFC exit {sfc.returncode})",
                    "\n\n".join(logs), sfc.returncode)

        def _done(res):
            if not widget_is_valid(self._servicing_out):
                return
            self._set_servicing_busy(False)
            summary, full, rc = res
            self._set_servicing_output(summary, full)
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="guided_repair",
                               command="DISM ScanHealth -> RestoreHealth -> SFC", returncode=rc)
            self._refresh_servicing_history()

        def _err(e: str):
            self._set_servicing_busy(False)
            self._set_servicing_output(f"Guided Repair error: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(lambda: self._set_servicing_busy(False))
        self._start_worker(w, pool=self._servicing_pool)

    def _run_wmi_verify(self) -> None:
        if self._servicing_busy:
            return
        self._set_servicing_busy(True)
        self._set_servicing_output("Verifying WMI repository (winmgmt /verifyrepository)...")

        def _run(_worker):
            import subprocess
            from modules.system_health import servicing
            cmd = servicing.wmi_verify_cmd()
            proc = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace", timeout=60,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return proc.returncode, " ".join(cmd), ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()

        def _done(res):
            if not widget_is_valid(self._servicing_out):
                return
            self._set_servicing_busy(False)
            rc, cmd_str, out = res
            self._set_servicing_output(f"WMI Verify finished (exit {rc})", out)
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="wmi_verify", command=cmd_str, returncode=rc)
            self._refresh_servicing_history()
            if "inconsistent" in out.lower() and self._confirm(
                "Salvage WMI Repository",
                "WMI repository reported inconsistent.\n\nRun `winmgmt /salvagerepository` to repair it safely?",
                icon=QMessageBox.Icon.Warning,
            ):
                self._run_wmi_salvage()

        def _err(e: str):
            self._set_servicing_busy(False)
            self._set_servicing_output(f"Error: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(lambda: self._set_servicing_busy(False))
        self._start_worker(w, pool=self._servicing_pool)

    def _run_wmi_salvage(self) -> None:
        self._set_servicing_busy(True)
        self._set_servicing_output("Salvaging WMI repository (winmgmt /salvagerepository)...")

        def _run(_worker):
            import subprocess
            from modules.system_health import servicing
            cmd = servicing.wmi_salvage_cmd()
            proc = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace", timeout=120,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return proc.returncode, " ".join(cmd), ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()

        def _done(res):
            self._set_servicing_busy(False)
            rc, cmd_str, out = res
            self._set_servicing_output(f"WMI Salvage finished (exit {rc})", out)
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="wmi_salvage", command=cmd_str, returncode=rc)
            self._refresh_servicing_history()

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(lambda e: (self._set_servicing_busy(False), self._set_servicing_output(f"Error: {e}")))
        w.signals.cancelled.connect(lambda: self._set_servicing_busy(False))
        self._start_worker(w, pool=self._servicing_pool)

    def _run_component_cleanup(self) -> None:
        if not self._confirm(
            "Component Cleanup",
            "Runs: dism /Online /Cleanup-Image /StartComponentCleanup\n\n"
            "Removes superseded Windows components from WinSxS. Can "
            "reclaim 2–10 GB. Takes several minutes. Continue?",
        ):
            return

        self._component_cleanup_btn.setEnabled(False)
        self._servicing_out.setText("Running Component Cleanup (this can take several minutes)...")

        def _run(_worker):
            from modules.system_health import servicing
            return servicing.run_component_cleanup()

        def _done(result):
            if not widget_is_valid(self._component_cleanup_btn):
                return
            self._component_cleanup_btn.setEnabled(True)
            self._servicing_out.setText(
                f"Component Cleanup finished (exit {result.returncode})\n{result.output[:500]}")
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="component_cleanup",
                               command=result.command, returncode=result.returncode)

        def _err(e: str):
            if not widget_is_valid(self._component_cleanup_btn):
                return
            self._component_cleanup_btn.setEnabled(True)
            self._servicing_out.setText(f"Error: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        self._workers.append(w)
        self._servicing_pool.start(w)

    def _run_sfc_scan(self) -> None:
        if not self._confirm(
            "SFC Scan",
            "Runs: sfc /scannow\n\nScans and repairs protected Windows "
            "system files. Can take 10-15 minutes. Continue?",
        ):
            return

        self._sfc_btn.setEnabled(False)
        self._servicing_out.setText("Running SFC scan (can take 10-15 minutes)...")

        def _run(_worker):
            from modules.system_health import servicing
            return servicing.run_sfc_scan()

        def _done(result):
            if not widget_is_valid(self._sfc_btn):
                return
            self._sfc_btn.setEnabled(True)
            self._servicing_out.setText(
                f"SFC scan finished (exit {result.returncode})\n{result.output[:500]}")
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="sfc_scan",
                               command=result.command, returncode=result.returncode)

        def _err(e: str):
            if not widget_is_valid(self._sfc_btn):
                return
            self._sfc_btn.setEnabled(True)
            self._servicing_out.setText(f"Error: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        self._workers.append(w)
        self._servicing_pool.start(w)

    def _run_restore_health(self) -> None:
        if not self._confirm(
            "DISM RestoreHealth",
            "Runs: dism /Online /Cleanup-Image /RestoreHealth\n\n"
            "Repairs component-store corruption. Can take 10-30 minutes. Continue?",
        ):
            return

        self._restore_health_btn.setEnabled(False)
        self._servicing_out.setText("Running DISM RestoreHealth (can take 10-30 minutes)...")

        def _run(_worker):
            from modules.system_health import servicing
            return servicing.run_restore_health()

        def _done(result):
            if not widget_is_valid(self._restore_health_btn):
                return
            self._restore_health_btn.setEnabled(True)
            self._servicing_out.setText(
                f"RestoreHealth finished (exit {result.returncode})\n{result.output[:500]}")
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="restore_health",
                               command=result.command, returncode=result.returncode)

        def _err(e: str):
            if not widget_is_valid(self._restore_health_btn):
                return
            self._restore_health_btn.setEnabled(True)
            self._servicing_out.setText(f"Error: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        self._workers.append(w)
        self._servicing_pool.start(w)

    def _run_chkdsk_schedule(self) -> None:
        if not self._confirm(
            "Schedule CHKDSK",
            "Runs: chkdsk C: /f /r /x\n\n"
            "Schedules a full disk check and repair for the NEXT REBOOT. "
            "Continue?",
            icon=QMessageBox.Icon.Warning,
        ):
            return

        self._chkdsk_btn.setEnabled(False)
        self._servicing_out.setText("Scheduling CHKDSK for next reboot...")

        def _run(_worker):
            from modules.system_health import servicing
            return servicing.run_chkdsk_schedule()

        def _done(result):
            if not widget_is_valid(self._chkdsk_btn):
                return
            self._chkdsk_btn.setEnabled(True)
            from modules.system_health import servicing
            scheduled = servicing.chkdsk_scheduled(servicing.system_drive())
            self._servicing_out.setText(
                (f"CHKDSK scheduled for {servicing.system_drive()} -- confirmed in BootExecute. "
                 "Reboot to run it." if scheduled else
                 f"CHKDSK was NOT confirmed as scheduled (exit {result.returncode}): "
                 + ("the boot-time check list (BootExecute) could not be read."
                    if scheduled is None else
                    "the boot-time check list (BootExecute) shows no check queued.")
                 + " Run 'chkdsk /f /r' yourself in an elevated prompt, or "
                 "'chkntfs " + servicing.system_drive() + "' to see what Windows reports.")
                + f"\n{result.output[:500]}")
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="chkdsk_schedule",
                               command=result.command, returncode=result.returncode)

        def _err(e: str):
            if not widget_is_valid(self._chkdsk_btn):
                return
            self._chkdsk_btn.setEnabled(True)
            self._servicing_out.setText(f"Error: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        self._workers.append(w)
        self._servicing_pool.start(w)

    def _on_reset_base_clicked(self) -> None:
        if not self._last_scan_health_clean:
            return
        from modules.system_health import servicing
        if servicing.has_pending_servicing_xml():
            QMessageBox.warning(
                self._tabs, "Pending Servicing Transaction",
                "Windows has a pending servicing transaction (WinSxS\\pending.xml). "
                "Restart the PC to finish pending updates before running Reset Base.",
            )
            return
        dlg = _ResetBaseConfirmDialog(self._tabs)
        if not dlg.exec():
            return
        self._do_reset_base_confirmed()

    def _do_reset_base_confirmed(self) -> None:
        self._set_servicing_busy(True)
        self._set_servicing_output("Creating a restore point before Reset Base...")

        def _run(_worker):
            from core.system_restore import create_restore_point
            from modules.system_health import servicing
            ok, msg = create_restore_point("Before System Health Reset Base")
            if not ok:
                raise RuntimeError(f"Could not create a restore point: {msg}")
            return servicing.run_reset_base()

        def _done(result):
            if not widget_is_valid(self._servicing_out):
                return
            self._last_scan_health_clean = False
            self._set_servicing_busy(False)
            self._set_servicing_output(
                f"Reset Base finished (exit {result.returncode})",
                f"Reset Base finished (exit {result.returncode})\n\n{result.output}",
            )
            from modules.system_health import history
            history.append_run(self.app.app_data_dir, action="reset_base",
                               command=result.command, returncode=result.returncode)
            self._refresh_servicing_history()

        def _err(e: str):
            if not widget_is_valid(self._servicing_out):
                return
            self._last_scan_health_clean = False
            self._set_servicing_busy(False)
            self._set_servicing_output(f"Reset Base did not run: {e}")

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(lambda: self._set_servicing_busy(False))
        self._start_worker(w, pool=self._servicing_pool)

    # ── Lifecycle ────────────────────────────────────────────────────

    def _on_tab_changed(self, index: int) -> None:
        if index == 1:
            self._refresh_servicing_history()
        elif index == 2 and not self._latency_loaded:
            self._refresh_latency_stats()
        elif self._storage_boot_tab is not None and self._tabs.widget(index) is self._storage_boot_tab:
            if not self._storage_boot_tab.loaded:
                self._storage_boot_tab.load()
        elif self._crash_stability_tab is not None and self._tabs.widget(index) is self._crash_stability_tab:
            self._crash_stability_tab.auto_load()
        elif self._power_thermal_tab is not None and self._tabs.widget(index) is self._power_thermal_tab:
            self._power_thermal_tab.auto_load()

    def on_activate(self) -> None:
        self._refresh_findings()

    def on_deactivate(self) -> None:
        if self._findings_worker is not None:
            self._findings_worker.cancel()
        if self._latency_worker is not None:
            self._latency_worker.cancel()
        if hasattr(self, "_crash_stability_tab") and self._crash_stability_tab is not None:
            self._crash_stability_tab.cancel()
        if hasattr(self, "_power_thermal_tab") and self._power_thermal_tab is not None:
            self._power_thermal_tab.cancel()

    def on_stop(self) -> None:
        self.cancel_all_workers()
        if hasattr(self, "_storage_boot_tab") and self._storage_boot_tab is not None:
            self._storage_boot_tab.cancel()
        if hasattr(self, "_crash_stability_tab") and self._crash_stability_tab is not None:
            self._crash_stability_tab.cancel()
        if hasattr(self, "_power_thermal_tab") and self._power_thermal_tab is not None:
            self._power_thermal_tab.cancel()

    def get_status_info(self) -> str:
        return "System Health"
