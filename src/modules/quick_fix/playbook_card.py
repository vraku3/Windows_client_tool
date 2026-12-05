"""UI card representing a multi-step Quick Fix Playbook (Recipe).

Allows 1-click execution of triage workflows with live progress,
cancellation support, optional System Restore Point creation, and
thread-safe signal marshaling.
"""

import logging
from typing import Optional

from PyQt6.QtCore import QThreadPool, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
)

from core.table_ui import set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.quick_fix import quick_fix_history
from modules.quick_fix.fix_actions import ALL_ACTIONS
from modules.quick_fix.quick_fix_playbooks import Playbook, PlaybookResult, run_playbook

logger = logging.getLogger(__name__)


def _get_playbook_pool(fallback_pool: QThreadPool) -> QThreadPool:
    if not isinstance(fallback_pool, QThreadPool):
        return fallback_pool
    try:
        from core.long_op_pool import get_long_op_pool
        return get_long_op_pool()
    except Exception:
        logger.warning("_get_playbook_pool: falling back after an error", exc_info=True)
        return fallback_pool


class PlaybookCard(QFrame):
    """UI card for launching and monitoring a multi-step triage recipe."""

    line_logged = pyqtSignal(str, str)  # (playbook_title, line)
    playbook_started = pyqtSignal(str)  # playbook_title
    playbook_finished = pyqtSignal(str, bool, str)  # (playbook_title, success, message)
    history_changed = pyqtSignal()

    def __init__(self, playbook: Playbook, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self._playbook = playbook
        self._worker: Optional[Worker] = None
        self._running = False
        self._thread_pool = QThreadPool.globalInstance()
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setSpacing(4)
        layout.setContentsMargins(10, 8, 10, 8)

        hdr_row = QHBoxLayout()
        hdr_row.setSpacing(6)
        icon_lbl = QLabel(self._playbook.icon)
        icon_lbl.setFont(QFont("", 12))
        hdr_row.addWidget(icon_lbl)

        title_lbl = QLabel(self._playbook.title)
        t_font = title_lbl.font()
        t_font.setBold(True)
        title_lbl.setFont(t_font)
        hdr_row.addWidget(title_lbl)

        hdr_row.addStretch()

        dur_lbl = QLabel(self._playbook.estimated_duration)
        set_role(dur_lbl, "muted")
        hdr_row.addWidget(dur_lbl)

        if self._playbook.reboot_required:
            rb_badge = QLabel("⚠ Reboot")
            set_role(rb_badge, "statusWarning")
            hdr_row.addWidget(rb_badge)

        layout.addLayout(hdr_row)

        desc_lbl = QLabel(self._playbook.description)
        desc_lbl.setWordWrap(True)
        set_role(desc_lbl, "muted")
        layout.addWidget(desc_lbl)

        self._restore_chk = QCheckBox("Create Restore Point first")
        self._restore_chk.setChecked(self._playbook.reboot_required)
        self._restore_chk.setToolTip("Create a Windows System Restore Point before running this playbook")
        layout.addWidget(self._restore_chk)

        self._progress = QProgressBar()
        self._progress.setRange(0, len(self._playbook.action_keys))
        self._progress.setValue(0)
        self._progress.setFormat("Step %v of %m (%p%)")
        self._progress.setTextVisible(True)
        self._progress.hide()
        layout.addWidget(self._progress)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self._run_btn = QPushButton("Run Playbook")
        self._run_btn.setObjectName("accentButton")
        self._run_btn.setToolTip(f"Execute all {len(self._playbook.action_keys)} steps of {self._playbook.title}")
        self._run_btn.clicked.connect(self._on_run_clicked)
        btn_row.addWidget(self._run_btn)

        self._cancel_btn = QPushButton("Cancel")
        self._cancel_btn.setObjectName("dangerButton")
        self._cancel_btn.setToolTip("Cancel this in-flight playbook execution after the current step")
        self._cancel_btn.clicked.connect(self.cancel)
        self._cancel_btn.hide()
        btn_row.addWidget(self._cancel_btn)

        self._status_lbl = QLabel("")
        set_role(self._status_lbl, "muted")
        btn_row.addWidget(self._status_lbl)

        btn_row.addStretch()
        layout.addLayout(btn_row)

    def _resolved_step_titles(self) -> list[str]:
        by_key = {a.key: a.title for a in ALL_ACTIONS}
        return [by_key.get(k, k) for k in self._playbook.action_keys]

    def _on_run_clicked(self) -> None:
        if self._running:
            return

        titles = self._resolved_step_titles()
        steps_list = "\n".join(f"  {i}. {t}" for i, t in enumerate(titles, start=1))
        msg = (
            f"Run the '{self._playbook.title}' playbook?\n\n"
            f"This will execute {len(titles)} repair steps sequentially:\n"
            f"{steps_list}\n\n"
            "Would you like to proceed?"
        )
        reply = QMessageBox.question(
            self,
            f"Run {self._playbook.title}",
            msg,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if self._running or not widget_is_valid(self):
            return

        self._start_execution()

    def _start_execution(self) -> None:
        self._running = True
        self._run_btn.setEnabled(False)
        self._restore_chk.setEnabled(False)
        self._cancel_btn.setEnabled(True)
        self._cancel_btn.setText("Cancel")
        self._cancel_btn.show()
        self._progress.setValue(0)
        self._progress.show()
        self._status_lbl.setText("Running...")
        set_role(self._status_lbl, "statusWarning")
        self.playbook_started.emit(self._playbook.title)

        want_restore = self._restore_chk.isChecked()
        pb = self._playbook

        def _make_restore_point() -> bool:
            try:
                from core.system_restore import create_restore_point
                ok, _msg = create_restore_point(f"WinClientTool: {pb.title}")
                return bool(ok)
            except Exception as exc:
                logger.warning("Playbook restore point failed: %s", exc)
                return False

        def worker_fn(worker_ctx):
            def out_cb(line: str):
                # Marshal via WorkerSignals (never touch QFrame signals on worker thread)
                worker_ctx.signals.log_line.emit(line)

            def step_cb(step_num: int, total_steps: int, step_name: str):
                worker_ctx.signals.progress.emit(step_num)

            return run_playbook(
                playbook=pb,
                output_cb=out_cb,
                step_cb=step_cb,
                create_restore_point_fn=_make_restore_point if want_restore else None,
                is_cancelled=lambda: getattr(worker_ctx, "is_cancelled", False),
            )

        w = Worker(worker_fn)
        self._worker = w
        w.signals.log_line.connect(lambda line, _w=w: self._on_log_line(_w, line))
        w.signals.progress.connect(lambda step, _w=w: self._on_progress(_w, step))
        w.signals.result.connect(lambda res, _w=w: self._on_done(_w, res))
        w.signals.error.connect(lambda err, _w=w: self._on_error(_w, err))
        w.signals.cancelled.connect(lambda _w=w: self._on_cancelled(_w))
        w.signals.finished.connect(lambda _w=w: self._on_finished(_w))
        _get_playbook_pool(self._thread_pool).start(w)

    def _on_log_line(self, worker, line: str) -> None:
        if not widget_is_valid(self) or self._worker is not worker:
            return
        self.line_logged.emit(self._playbook.title, line)

    def _on_progress(self, worker, current_step: int) -> None:
        if not widget_is_valid(self) or self._worker is not worker:
            return
        self._progress.setValue(current_step)

    def _on_finished(self, worker) -> None:
        if self._worker is worker:
            self._worker = None

    def _on_done(self, worker, result: PlaybookResult) -> None:
        if not widget_is_valid(self) or self._worker is not worker:
            return
        self._running = False
        self._worker = None
        self._run_btn.setEnabled(True)
        self._restore_chk.setEnabled(True)
        self._cancel_btn.hide()
        self._progress.hide()

        status_msg = f"{result.executed_steps}/{result.total_steps} steps in {result.elapsed_seconds:.1f}s"
        outcome = "ok" if result.success else "error"
        quick_fix_history.record(f"Playbook: {self._playbook.title}", outcome)
        self.history_changed.emit()

        if result.success:
            self._status_lbl.setText(f"Completed ({status_msg})")
            set_role(self._status_lbl, "statusSuccess")
            self.playbook_finished.emit(self._playbook.title, True, status_msg)
        else:
            self._status_lbl.setText(f"Warnings ({status_msg})")
            set_role(self._status_lbl, "statusWarning")
            self.playbook_finished.emit(self._playbook.title, False, status_msg)

    def _on_error(self, worker, err: str) -> None:
        if not widget_is_valid(self) or self._worker is not worker:
            return
        self._running = False
        self._worker = None
        self._run_btn.setEnabled(True)
        self._restore_chk.setEnabled(True)
        self._cancel_btn.hide()
        self._progress.hide()
        self._status_lbl.setText("Error")
        set_role(self._status_lbl, "statusError")
        quick_fix_history.record(f"Playbook: {self._playbook.title}", "error")
        self.history_changed.emit()
        self.line_logged.emit(self._playbook.title, f"ERROR: {err}")
        self.playbook_finished.emit(self._playbook.title, False, str(err))

    def _on_cancelled(self, worker) -> None:
        if not widget_is_valid(self) or self._worker is not worker:
            return
        self._running = False
        self._worker = None
        self._run_btn.setEnabled(True)
        self._restore_chk.setEnabled(True)
        self._cancel_btn.hide()
        self._progress.hide()
        self._status_lbl.setText("Cancelled")
        set_role(self._status_lbl, "muted")

    def cancel(self) -> None:
        if self._worker is not None and self._running:
            retire([self._worker])
            self._running = False
            self._worker = None
            if not widget_is_valid(self):
                return
            self._run_btn.setEnabled(True)
            self._restore_chk.setEnabled(True)
            self._cancel_btn.hide()
            self._progress.hide()
            self._status_lbl.setText("Cancelled")
            set_role(self._status_lbl, "muted")
            quick_fix_history.record(f"Playbook: {self._playbook.title}", "cancelled")
            self.history_changed.emit()
            self.line_logged.emit(self._playbook.title, "Execution cancelled by user.")
            self.playbook_finished.emit(self._playbook.title, False, "Cancelled")
