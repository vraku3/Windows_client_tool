"""Unified Collapsible Console Log Drawer for Quick Fix module.

Displays live timestamped output from fix actions and triage playbooks,
with per-action execution timers, line count badge, Copy, Save Log, and Clear controls.
"""

import logging
import time
from typing import Dict

from PyQt6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from core.table_ui import set_role
from core.widget_life import widget_is_valid

logger = logging.getLogger(__name__)
MAX_CONSOLE_LINES = 5000


class QuickFixConsoleDrawer(QFrame):
    """Collapsible drawer showing unified stream of logs with execution timing."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self._expanded = False
        self._line_count = 0
        self._start_times: Dict[str, float] = {}
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(4)

        header_row = QHBoxLayout()
        header_row.setSpacing(8)

        self._toggle_btn = QPushButton("📟 Console Log (0)")
        self._toggle_btn.setToolTip("Toggle slide-out console log drawer to inspect live command output")
        self._toggle_btn.clicked.connect(self.toggle_expanded)
        header_row.addWidget(self._toggle_btn)

        self._timer_lbl = QLabel("Ready")
        set_role(self._timer_lbl, "muted")
        header_row.addWidget(self._timer_lbl)

        header_row.addStretch()

        self._copy_btn = QPushButton("Copy")
        self._copy_btn.setToolTip("Copy console log to clipboard")
        self._copy_btn.clicked.connect(self.copy_log)
        header_row.addWidget(self._copy_btn)

        self._save_btn = QPushButton("Save Log…")
        self._save_btn.setToolTip("Export console log to a text file")
        self._save_btn.clicked.connect(self.save_log)
        header_row.addWidget(self._save_btn)

        self._clear_btn = QPushButton("Clear")
        self._clear_btn.setToolTip("Clear all console log lines")
        self._clear_btn.clicked.connect(self.clear_log)
        header_row.addWidget(self._clear_btn)

        layout.addLayout(header_row)

        self._text_edit = QPlainTextEdit()
        self._text_edit.setReadOnly(True)
        self._text_edit.setMaximumHeight(180)
        self._text_edit.setMaximumBlockCount(MAX_CONSOLE_LINES)
        set_role(self._text_edit, "mono")
        self._text_edit.hide()
        layout.addWidget(self._text_edit)

    def toggle_expanded(self) -> None:
        if not widget_is_valid(self):
            return
        self._expanded = not self._expanded
        self._text_edit.setVisible(self._expanded)
        arrow = "▲" if self._expanded else "▼"
        self._toggle_btn.setText(f"📟 Console Log ({self._line_count}) {arrow}")

    def append_line(self, source: str, line: str) -> None:
        if not widget_is_valid(self):
            return
        timestamp = time.strftime("%H:%M:%S")
        prefix = f"[{timestamp}] [{source}] " if source else f"[{timestamp}] "
        full_line = f"{prefix}{line}"
        self._text_edit.appendPlainText(full_line)
        self._line_count += 1
        arrow = "▲" if self._expanded else "▼"
        self._toggle_btn.setText(f"📟 Console Log ({self._line_count}) {arrow}")

    def notify_start(self, action_name: str) -> None:
        if not widget_is_valid(self):
            return
        self._start_times[action_name] = time.monotonic()
        self._timer_lbl.setText(f"Running: {action_name}...")
        set_role(self._timer_lbl, "statusWarning")

    def notify_complete(self, action_name: str, success: bool, message: str = "") -> None:
        if not widget_is_valid(self):
            return
        elapsed_str = ""
        started = self._start_times.pop(action_name, None)
        if started is not None:
            elapsed = time.monotonic() - started
            elapsed_str = f" in {elapsed:.1f}s"

        status = "Completed" if success else "Failed"
        suffix = f": {message}" if message else ""
        self._timer_lbl.setText(f"{action_name} {status}{elapsed_str}{suffix}")
        set_role(self._timer_lbl, "statusSuccess" if success else "statusError")

    def copy_log(self) -> None:
        if not widget_is_valid(self):
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._text_edit.toPlainText())
            self._timer_lbl.setText("Console log copied to clipboard.")
            set_role(self._timer_lbl, "statusInfo")

    def save_log(self) -> None:
        if not widget_is_valid(self):
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Quick Fix Console Log", "quick-fix-log.txt", "Log files (*.txt *.log)"
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._text_edit.toPlainText())
            self._timer_lbl.setText(f"Saved log to {path}")
            set_role(self._timer_lbl, "statusSuccess")
        except OSError as exc:
            logger.warning("Could not save Quick Fix console log: %s", exc)
            self._timer_lbl.setText(f"Save failed: {exc}")
            set_role(self._timer_lbl, "statusError")

    def clear_log(self) -> None:
        if not widget_is_valid(self):
            return
        self._text_edit.clear()
        self._line_count = 0
        arrow = "▲" if self._expanded else "▼"
        self._toggle_btn.setText(f"📟 Console Log (0) {arrow}")
        self._timer_lbl.setText("Cleared")
        set_role(self._timer_lbl, "muted")
