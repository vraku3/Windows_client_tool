"""Crash & Stability Forensics Tab for System Health Module.

Displays:
1. Recent BugCheck / BSOD events (WER-SystemErrorReporting EventID 1001).
2. Crash dump files on disk (Minidump, MEMORY.DMP, LiveKernelReports).
3. Recent application crashes & hangs (Application Error 1000 / Hang 1002).

Zero inline stylesheets — all visual roles come from QSS object names and
``core.semantic_colors.semantic``.
"""
from __future__ import annotations

import logging
import os
import subprocess
from typing import List, Optional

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
from core.windows_utils import system32, system_root
from core.worker import Worker, retire
from modules.system_health.crash_forensics import (
    CrashForensicsSnapshot,
    clear_dump_files,
    collect_crash_forensics,
)

logger = logging.getLogger(__name__)


def _configure_readonly_table(table: QTableWidget, headers: List[str], widths: List[int]) -> None:
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    table.setAlternatingRowColors(True)
    table.verticalHeader().setVisible(False)
    for idx, width in enumerate(widths):
        table.horizontalHeader().setSectionResizeMode(idx, QHeaderView.ResizeMode.Interactive)
        table.setColumnWidth(idx, width)


class CrashStabilityTab(QWidget):
    """Crash & Stability Forensics tab hosted inside System Health."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._workers: List[Worker] = []
        self._refresh_worker: Optional[Worker] = None
        self._loaded: bool = False
        self._snapshot: Optional[CrashForensicsSnapshot] = None

        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        # Toolbar
        toolbar = QHBoxLayout()
        self._refresh_btn = QPushButton("🔄  Refresh", self)
        self._refresh_btn.setToolTip("Rescan BugCheck history, crash dump files, and recent application crashes/hangs")
        self._refresh_btn.clicked.connect(self.refresh)

        self._open_minidump_btn = QPushButton("📂  Open Minidump Folder", self)
        self._open_minidump_btn.setToolTip("Open Windows\\Minidump in File Explorer")
        self._open_minidump_btn.clicked.connect(self._open_minidump_folder)

        self._open_lkr_btn = QPushButton("📂  Open LiveKernelReports", self)
        self._open_lkr_btn.setToolTip("Open Windows\\LiveKernelReports in File Explorer")
        self._open_lkr_btn.clicked.connect(self._open_live_kernel_reports)

        self._clean_dumps_btn = QPushButton("🗑️  Clean Dump Files", self)
        self._clean_dumps_btn.setToolTip("Delete discovered .dmp crash dump files after confirmation")
        self._clean_dumps_btn.setEnabled(False)
        self._clean_dumps_btn.clicked.connect(self._clean_dump_files)

        self._mdsched_btn = QPushButton("🧪  Memory Diagnostic (mdsched)", self)
        self._mdsched_btn.setToolTip("Launch Windows Memory Diagnostic (mdsched.exe) to test RAM for hardware faults")
        self._mdsched_btn.clicked.connect(self._launch_mdsched)

        self._status_lbl = QLabel("Click Refresh to inspect crash dumps and stability logs", self)
        self._status_lbl.setObjectName("muted")

        toolbar.addWidget(self._refresh_btn)
        toolbar.addWidget(self._open_minidump_btn)
        toolbar.addWidget(self._open_lkr_btn)
        toolbar.addWidget(self._clean_dumps_btn)
        toolbar.addWidget(self._mdsched_btn)
        toolbar.addStretch()
        toolbar.addWidget(self._status_lbl)
        layout.addLayout(toolbar)

        # Summary banner
        self._summary_lbl = QLabel("Crash & Stability Summary: Click Refresh to scan", self)
        self._summary_lbl.setObjectName("subheading")
        self._summary_lbl.setWordWrap(True)
        layout.addWidget(self._summary_lbl)

        # 1. BugCheck table
        layout.addWidget(QLabel("<b>BugChecks / BSODs (Last 90 Days):</b>", self))
        self._bugcheck_table = QTableWidget(0, 4, self)
        _configure_readonly_table(
            self._bugcheck_table,
            ["Timestamp", "Stop Code", "Description", "Parameters"],
            [155, 110, 260, 320],
        )
        layout.addWidget(self._bugcheck_table, 1)

        # 2. Dump files table
        layout.addWidget(QLabel("<b>Crash Dump Files (Minidump, MEMORY.DMP, LiveKernelReports):</b>", self))
        self._dumps_table = QTableWidget(0, 5, self)
        _configure_readonly_table(
            self._dumps_table,
            ["Subsystem", "File", "Size MB", "Modified", "Path"],
            [165, 220, 85, 155, 320],
        )
        layout.addWidget(self._dumps_table, 1)

        # 3. Application crashes & hangs table
        layout.addWidget(QLabel("<b>Application Crashes & Hangs (Last 14 Days):</b>", self))
        self._apps_table = QTableWidget(0, 4, self)
        _configure_readonly_table(
            self._apps_table,
            ["Application", "Crashes", "Hangs", "Latest"],
            [260, 90, 90, 165],
        )
        layout.addWidget(self._apps_table, 1)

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
        self._status_lbl.setText("Scanning BugCheck events, dump files, and application crashes...")

        def _work(worker: Worker) -> Optional[CrashForensicsSnapshot]:
            if worker.is_cancelled:
                return None
            return collect_crash_forensics(is_cancelled=lambda: worker.is_cancelled)

        w = Worker(_work)
        self._refresh_worker = w

        def _on_done(snapshot: Optional[CrashForensicsSnapshot]) -> None:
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
        retire(self._workers)

    # ── UI population ─────────────────────────────────────────────────

    def _apply_snapshot(self, snap: CrashForensicsSnapshot) -> None:
        self._snapshot = snap

        # Summary banner
        total_app_events = sum(a.crashes + a.hangs for a in snap.app_crashes)
        self._summary_lbl.setText(
            f"BugChecks (90d): {len(snap.bugchecks)}  ·  "
            f"Dump Files: {len(snap.dumps)} ({snap.total_dump_mb:.2f} MB)  ·  "
            f"App Crashes/Hangs (14d): {total_app_events} ({len(snap.app_crashes)} apps)"
        )
        self._clean_dumps_btn.setEnabled(bool(snap.dumps))
        self._status_lbl.setText(
            f"Updated · {len(snap.bugchecks)} BugCheck(s), {len(snap.dumps)} dump(s), {len(snap.app_crashes)} app(s)"
        )

        # BugChecks table
        self._bugcheck_table.setRowCount(len(snap.bugchecks))
        for r, bc in enumerate(snap.bugchecks):
            self._bugcheck_table.setItem(r, 0, QTableWidgetItem(bc.timestamp))
            code_item = QTableWidgetItem(bc.code_hex)
            code_item.setForeground(QColor(semantic("error")))
            self._bugcheck_table.setItem(r, 1, code_item)
            self._bugcheck_table.setItem(r, 2, QTableWidgetItem(bc.stop_name))
            param_item = QTableWidgetItem(bc.parameters)
            if bc.dump_file:
                param_item.setToolTip(f"Dump file: {bc.dump_file}")
            self._bugcheck_table.setItem(r, 3, param_item)

        # Dump files table
        self._dumps_table.setRowCount(len(snap.dumps))
        for r, dmp in enumerate(snap.dumps):
            self._dumps_table.setItem(r, 0, QTableWidgetItem(dmp.subsystem))
            self._dumps_table.setItem(r, 1, QTableWidgetItem(dmp.name))
            size_item = QTableWidgetItem(f"{dmp.size_mb:.2f}")
            if dmp.size_mb >= 250.0:
                size_item.setForeground(QColor(semantic("warning")))
            self._dumps_table.setItem(r, 2, size_item)
            self._dumps_table.setItem(r, 3, QTableWidgetItem(dmp.modified))
            self._dumps_table.setItem(r, 4, QTableWidgetItem(dmp.full_path))

        # App crashes table
        self._apps_table.setRowCount(len(snap.app_crashes))
        for r, app in enumerate(snap.app_crashes):
            self._apps_table.setItem(r, 0, QTableWidgetItem(app.app_name))
            c_item = QTableWidgetItem(str(app.crashes))
            if app.crashes >= 3:
                c_item.setForeground(QColor(semantic("error")))
            elif app.crashes > 0:
                c_item.setForeground(QColor(semantic("warning")))
            self._apps_table.setItem(r, 1, c_item)
            h_item = QTableWidgetItem(str(app.hangs))
            if app.hangs > 0:
                h_item.setForeground(QColor(semantic("warning")))
            self._apps_table.setItem(r, 2, h_item)
            self._apps_table.setItem(r, 3, QTableWidgetItem(app.latest))

    # ── Actions ───────────────────────────────────────────────────────

    def _open_folder(self, path: str, label: str) -> None:
        if not os.path.isdir(path):
            QMessageBox.information(
                self,
                f"{label} Not Found",
                f"The folder does not exist on this PC:\n\n{path}",
            )
            return
        try:
            subprocess.Popen(["explorer.exe", path])
        except OSError as exc:
            QMessageBox.warning(self, "Open Folder Failed", f"Could not open {path}:\n{exc}")

    def _open_minidump_folder(self) -> None:
        self._open_folder(os.path.join(system_root(), "Minidump"), "Minidump Folder")

    def _open_live_kernel_reports(self) -> None:
        self._open_folder(os.path.join(system_root(), "LiveKernelReports"), "LiveKernelReports")

    def _clean_dump_files(self) -> None:
        if not self._snapshot or not self._snapshot.dumps:
            return
        paths = [d.full_path for d in self._snapshot.dumps]
        ans = QMessageBox.question(
            self,
            "Clean Crash Dump Files",
            f"Delete {len(paths)} crash dump file(s) totaling {self._snapshot.total_dump_mb:.2f} MB?\n\n"
            "Only .dmp files listed above will be deleted. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self._clean_dumps_btn.setEnabled(False)
        self._status_lbl.setText("Deleting crash dump files...")

        def _work(worker: Worker):
            if worker.is_cancelled:
                return None
            return clear_dump_files(paths)

        w = Worker(_work)

        def _done(res) -> None:
            if not widget_is_valid(self):
                return
            if res is None:
                return
            deleted, freed_mb, errors = res
            msg = f"Deleted {deleted} dump file(s), freed {freed_mb:.2f} MB."
            if errors:
                msg += f"\n\n{len(errors)} error(s):\n" + "\n".join(errors[:5])
                QMessageBox.warning(self, "Clean Dump Files", msg)
            else:
                QMessageBox.information(self, "Clean Dump Files", msg)
            self.refresh()

        def _err(err_msg: str) -> None:
            if widget_is_valid(self):
                self._status_lbl.setText(f"Cleanup error: {err_msg}")
                self._clean_dumps_btn.setEnabled(bool(self._snapshot and self._snapshot.dumps))

        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        w.signals.cancelled.connect(
            lambda: self._clean_dumps_btn.setEnabled(bool(self._snapshot and self._snapshot.dumps))
            if widget_is_valid(self._clean_dumps_btn) else None
        )
        w.signals.finished.connect(lambda: self._workers.remove(w) if w in self._workers else None)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _launch_mdsched(self) -> None:
        ans = QMessageBox.question(
            self,
            "Windows Memory Diagnostic",
            "Launch Windows Memory Diagnostic (mdsched.exe) to check system RAM for errors?\n\n"
            "You can choose to restart immediately or schedule the test for the next reboot.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        exe = os.path.join(system32(), "mdsched.exe")
        if not os.path.isfile(exe):
            exe = "mdsched.exe"
        try:
            subprocess.Popen([exe])
        except OSError as exc:
            QMessageBox.warning(self, "Launch Failed", f"Could not launch mdsched.exe:\n{exc}")
