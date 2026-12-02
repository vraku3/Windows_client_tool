"""Power & Thermal Diagnostics Tab for System Health Module.

Displays:
1. Active power plan, last wake source, and 14-day thermal throttling count.
2. Key AC/DC power settings (Processor, PCIe ASPM, USB Selective Suspend, Disk).
3. Active power requests keeping the display or system awake.
4. Wake-armed devices (with one-click disarm) and active wake timers.

Zero inline stylesheets — all visual roles come from QSS object names and
``core.semantic_colors.semantic``.
"""
from __future__ import annotations

import logging
import os
import tempfile
import webbrowser
from typing import List, Optional, Tuple

from PyQt6.QtCore import QThreadPool
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.semantic_colors import semantic
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.system_health.power_thermal_engine import (
    PowerThermalSnapshot,
    collect_power_thermal,
    disarm_wake_device,
    generate_energy_report,
)

logger = logging.getLogger(__name__)

WAKE_ARMED_TYPE = "Wake-Armed Device"
WAKE_TIMER_TYPE = "Wake Timer"


def _configure_readonly_table(
    table: QTableWidget,
    headers: List[str],
    widths: List[int],
) -> None:
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    table.setAlternatingRowColors(True)
    table.verticalHeader().setVisible(False)
    for idx, width in enumerate(widths):
        table.horizontalHeader().setSectionResizeMode(idx, QHeaderView.ResizeMode.Interactive)
        table.setColumnWidth(idx, width)


class PowerThermalTab(QWidget):
    """Power & Thermal diagnostics tab hosted inside System Health."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._workers: List[Worker] = []
        self._refresh_worker: Optional[Worker] = None
        self._action_worker: Optional[Worker] = None
        self._loaded: bool = False
        self._snapshot: Optional[PowerThermalSnapshot] = None

        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        # Toolbar
        toolbar = QHBoxLayout()
        self._refresh_btn = QPushButton("🔄  Refresh", self)
        self._refresh_btn.setToolTip(
            "Re-query active power plan, key AC/DC settings, wake sources, power requests, and thermal throttling"
        )
        self._refresh_btn.clicked.connect(self.refresh)

        self._disarm_btn = QPushButton("🚫  Disarm Selected Wake Device", self)
        self._disarm_btn.setToolTip(
            "Disable wake capability for the selected Wake-Armed Device (powercfg /devicedisablewake)"
        )
        self._disarm_btn.setEnabled(False)
        self._disarm_btn.clicked.connect(self._disarm_selected_device)

        self._energy_btn = QPushButton("⚡  Generate Energy Report (5s)", self)
        self._energy_btn.setToolTip(
            "Run powercfg /energy /duration 5 and open the generated HTML efficiency report"
        )
        self._energy_btn.clicked.connect(self._generate_energy_report)

        self._status_lbl = QLabel("Click Refresh to inspect power settings and wake sources", self)
        self._status_lbl.setObjectName("muted")

        toolbar.addWidget(self._refresh_btn)
        toolbar.addWidget(self._disarm_btn)
        toolbar.addWidget(self._energy_btn)
        toolbar.addStretch()
        toolbar.addWidget(self._status_lbl)
        layout.addLayout(toolbar)

        # Summary banner
        self._summary_lbl = QLabel("Power & Thermal Summary: Click Refresh to scan", self)
        self._summary_lbl.setObjectName("subheading")
        self._summary_lbl.setWordWrap(True)
        layout.addWidget(self._summary_lbl)

        # 1. Key Power Settings table
        layout.addWidget(QLabel("<b>Key Power Settings (Current Scheme):</b>", self))
        self._settings_table = QTableWidget(0, 4, self)
        _configure_readonly_table(
            self._settings_table,
            ["Category", "Power Setting", "AC Value", "DC Value"],
            [130, 290, 170, 170],
        )
        layout.addWidget(self._settings_table, 1)

        # 2. Active Power Requests table
        layout.addWidget(QLabel("<b>Active Power Requests (Preventing Sleep / Display Off):</b>", self))
        self._requests_table = QTableWidget(0, 3, self)
        _configure_readonly_table(
            self._requests_table,
            ["Category", "Process / Driver Keeping Awake", "Reason"],
            [115, 340, 300],
        )
        layout.addWidget(self._requests_table, 1)

        # 3. Wake-Armed Devices & Wake Timers table
        layout.addWidget(QLabel("<b>Wake-Armed Devices & Active Wake Timers:</b>", self))
        self._wake_table = QTableWidget(0, 2, self)
        _configure_readonly_table(
            self._wake_table,
            ["Type", "Device / Wake Timer"],
            [170, 580],
        )
        self._wake_table.itemSelectionChanged.connect(self._update_disarm_button)
        layout.addWidget(self._wake_table, 1)

    # ── Public lifecycle API ──────────────────────────────────────────

    def auto_load(self) -> None:
        if not self._loaded:
            self._loaded = True
            self.refresh()

    def refresh(self) -> None:
        if not widget_is_valid(self):
            return
        if self._refresh_worker is not None:
            self._refresh_worker.cancel()

        self._refresh_btn.setEnabled(False)
        self._status_lbl.setText("Querying power plan, wake sources, power requests, and thermal events...")

        def _work(worker: Worker) -> Optional[PowerThermalSnapshot]:
            if worker.is_cancelled:
                return None
            return collect_power_thermal(is_cancelled=lambda: worker.is_cancelled)

        w = Worker(_work)
        self._refresh_worker = w

        def _on_done(snapshot: Optional[PowerThermalSnapshot]) -> None:
            if self._refresh_worker is w:
                self._refresh_worker = None
            if not widget_is_valid(self):
                return
            self._refresh_btn.setEnabled(True)
            if snapshot is None:
                return
            self._loaded = True
            self._apply_snapshot(snapshot)

        def _on_err(msg: str) -> None:
            if self._refresh_worker is w:
                self._refresh_worker = None
            if not widget_is_valid(self):
                return
            self._refresh_btn.setEnabled(True)
            self._status_lbl.setText(f"Scan failed: {msg}")

        def _on_cancelled() -> None:
            if self._refresh_worker is w:
                self._refresh_worker = None
            if widget_is_valid(self._refresh_btn):
                self._refresh_btn.setEnabled(True)
                self._status_lbl.setText("Scan cancelled")

        w.signals.result.connect(_on_done)
        w.signals.error.connect(_on_err)
        w.signals.cancelled.connect(_on_cancelled)
        w.signals.finished.connect(lambda: self._workers.remove(w) if w in self._workers else None)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def cancel(self) -> None:
        self._refresh_worker = None
        self._action_worker = None
        retire(self._workers)

    # ── UI population ─────────────────────────────────────────────────

    def _apply_snapshot(self, snap: PowerThermalSnapshot) -> None:
        self._snapshot = snap

        plan_text = snap.active_plan_name or "Unknown"
        last_wake_text = snap.last_wake or "None recorded"
        self._summary_lbl.setText(
            f"Active Power Plan: {plan_text}  ·  "
            f"Last Wake: {last_wake_text}  ·  "
            f"Thermal Throttling (14d): {snap.throttling_events_14d}"
        )

        status_parts = [
            f"Updated · {len(snap.key_settings)} setting(s)",
            f"{len(snap.power_requests)} request(s)",
            f"{len(snap.wake_armed_devices)} wake device(s)",
            f"{len(snap.wake_timers)} timer(s)",
        ]
        if snap.notes:
            status_parts.append(snap.notes[0])
        self._status_lbl.setText(" · ".join(status_parts))

        # 1. Key settings table
        self._settings_table.setRowCount(len(snap.key_settings))
        for r, entry in enumerate(snap.key_settings):
            self._settings_table.setItem(r, 0, QTableWidgetItem(entry.subgroup))
            self._settings_table.setItem(r, 1, QTableWidgetItem(entry.setting))
            self._settings_table.setItem(r, 2, QTableWidgetItem(entry.ac_value))
            self._settings_table.setItem(r, 3, QTableWidgetItem(entry.dc_value))

        # 2. Power requests table
        self._requests_table.setRowCount(len(snap.power_requests))
        for r, req in enumerate(snap.power_requests):
            cat_item = QTableWidgetItem(req.category)
            cat_item.setForeground(QColor(semantic("warning")))
            self._requests_table.setItem(r, 0, cat_item)
            self._requests_table.setItem(r, 1, QTableWidgetItem(req.requester))
            self._requests_table.setItem(r, 2, QTableWidgetItem(req.reason))

        # 3. Wake-armed devices + wake timers table
        wake_rows: List[Tuple[str, str]] = [
            (WAKE_ARMED_TYPE, dev) for dev in snap.wake_armed_devices
        ] + [
            (WAKE_TIMER_TYPE, tmr) for tmr in snap.wake_timers
        ]
        self._wake_table.setRowCount(len(wake_rows))
        for r, (kind, desc) in enumerate(wake_rows):
            kind_item = QTableWidgetItem(kind)
            if kind == WAKE_TIMER_TYPE:
                kind_item.setForeground(QColor(semantic("info")))
            self._wake_table.setItem(r, 0, kind_item)
            self._wake_table.setItem(r, 1, QTableWidgetItem(desc))

        self._update_disarm_button()

    # ── Selection & actions ───────────────────────────────────────────

    def _selected_wake_device(self) -> Optional[str]:
        row = self._wake_table.currentRow()
        if row < 0:
            return None
        type_item = self._wake_table.item(row, 0)
        name_item = self._wake_table.item(row, 1)
        if type_item is None or name_item is None:
            return None
        if type_item.text() != WAKE_ARMED_TYPE:
            return None
        name = name_item.text().strip()
        return name or None

    def _update_disarm_button(self) -> None:
        if not widget_is_valid(self._disarm_btn):
            return
        busy = self._action_worker is not None
        self._disarm_btn.setEnabled((not busy) and (self._selected_wake_device() is not None))

    def _disarm_selected_device(self) -> None:
        device_name = self._selected_wake_device()
        if not device_name or not widget_is_valid(self):
            return

        self._disarm_btn.setEnabled(False)
        self._status_lbl.setText(f"Disarming wake capability for '{device_name}'...")

        def _work(worker: Worker) -> Optional[Tuple[bool, str]]:
            if worker.is_cancelled:
                return None
            return disarm_wake_device(device_name)

        w = Worker(_work)
        self._action_worker = w

        def _on_done(res: Optional[Tuple[bool, str]]) -> None:
            if self._action_worker is w:
                self._action_worker = None
            if not widget_is_valid(self):
                return
            self._update_disarm_button()
            if res is None:
                return
            ok, msg = res
            self._status_lbl.setText(msg)
            if ok:
                self.refresh()
            else:
                QMessageBox.warning(self, "Disarm Wake Device Failed", msg)

        def _on_err(msg: str) -> None:
            if self._action_worker is w:
                self._action_worker = None
            if not widget_is_valid(self):
                return
            self._update_disarm_button()
            self._status_lbl.setText(f"Disarm failed: {msg}")

        def _on_cancelled() -> None:
            if self._action_worker is w:
                self._action_worker = None
            if widget_is_valid(self):
                self._update_disarm_button()

        w.signals.result.connect(_on_done)
        w.signals.error.connect(_on_err)
        w.signals.cancelled.connect(_on_cancelled)
        w.signals.finished.connect(lambda: self._workers.remove(w) if w in self._workers else None)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _generate_energy_report(self) -> None:
        if not widget_is_valid(self):
            return
        output_html = os.path.join(tempfile.gettempdir(), "WinClientTool_energy_report.html")
        self._energy_btn.setEnabled(False)
        self._status_lbl.setText("Generating 5-second Energy Efficiency Report (powercfg /energy)...")

        def _work(worker: Worker) -> Optional[Tuple[bool, str]]:
            if worker.is_cancelled:
                return None
            return generate_energy_report(output_html)

        w = Worker(_work)
        self._action_worker = w

        def _on_done(res: Optional[Tuple[bool, str]]) -> None:
            if self._action_worker is w:
                self._action_worker = None
            if not widget_is_valid(self):
                return
            self._energy_btn.setEnabled(True)
            self._update_disarm_button()
            if res is None:
                return
            ok, detail = res
            if ok:
                self._status_lbl.setText(f"Energy report saved to {detail}")
                try:
                    webbrowser.open(f"file:///{detail.replace(os.sep, '/')}")
                except Exception as exc:
                    logger.debug("Could not open energy report in browser: %s", exc)
            else:
                self._status_lbl.setText(f"Energy report failed: {detail}")
                QMessageBox.warning(self, "Energy Report Failed", detail)

        def _on_err(msg: str) -> None:
            if self._action_worker is w:
                self._action_worker = None
            if not widget_is_valid(self):
                return
            self._energy_btn.setEnabled(True)
            self._update_disarm_button()
            self._status_lbl.setText(f"Energy report failed: {msg}")

        def _on_cancelled() -> None:
            if self._action_worker is w:
                self._action_worker = None
            if widget_is_valid(self):
                self._energy_btn.setEnabled(True)
                self._update_disarm_button()

        w.signals.result.connect(_on_done)
        w.signals.error.connect(_on_err)
        w.signals.cancelled.connect(_on_cancelled)
        w.signals.finished.connect(lambda: self._workers.remove(w) if w in self._workers else None)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)
