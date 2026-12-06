"""_RunAllTab — runs the checked maintenance stages (Windows Update / winget /
Microsoft Store / Cleanup-safe / DISM) in sequence via ``RunAllController``,
then writes run history and an HTML maintenance report.

Cancellation is checked between AND within stages — stage_runners.py's per-
item loops (e.g. installing updates one at a time) take the same
`worker.is_cancelled` check, so Stop takes effect before the next package,
not only between stages. A package already installing is allowed to finish:
killing an installer mid-write can leave an application half-installed.
"""
import logging
import os
import time
from typing import Optional

from PyQt6.QtCore import QElapsedTimer, Qt, QThreadPool, QTimer  # noqa: F401 -- tests patch QThreadPool here
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QFrame, QHBoxLayout, QLabel, QMessageBox,
    QPlainTextEdit, QPushButton, QSplitter, QVBoxLayout, QWidget,
)

from core.table_ui import set_role
from core.widget_life import widget_is_valid
from modules.updates import run_checkpoint
from modules.updates.run_all_controller import (
    MAX_LOG_LINES,
    STALL_AFTER_S,
    RunAllController,
    RunAllSnapshot,
)
from .activity_widget import ActivityWidget

logger = logging.getLogger(__name__)

_STAGE_BADGE_MAP = {
    "pending": ("○ Queued", "muted"),
    "running": ("⟳ Running", "statusInfo"),
    "done": ("✓ Done", "statusSuccess"),
    "reboot_required": ("↻ Reboot req.", "statusWarning"),
    "partial": ("⚠ Partial", "statusWarning"),
    "failed": ("✕ Failed", "statusError"),
    "skipped": ("— Skipped", "muted"),
    "cancelled": ("— Stopped", "statusWarning"),
}


def format_running_status(phase: str, elapsed_s: float, idle_s: float = 0.0) -> str:
    text = f"{phase or 'Working'}… {int(elapsed_s) // 60}m {int(elapsed_s) % 60:02d}s"
    if idle_s >= STALL_AFTER_S:
        text += f" — no output for {int(idle_s) // 60}m"
    return text


class _RunAllTab(QWidget):
    def __init__(self, parent=None, controller: Optional[RunAllController] = None):
        super().__init__(parent)
        self.app = None
        self._controller = controller if controller is not None else RunAllController(parent=self)
        self._owns_controller = controller is None
        self._workers = self._controller._workers
        self._last_data: dict = {}
        self._op_timer: Optional[QElapsedTimer] = None
        self._busy_owner = ""
        self._running = False
        self._starting = False
        self._phase = ""
        self._last_activity = 0.0
        self._last_report_path: Optional[str] = None
        self._module_active = True
        self._setup_ui()
        self._connect_controller()

    def _connect_controller(self) -> None:
        self._controller.snapshot_changed.connect(self._on_snapshot)
        self._controller.log_appended.connect(self._on_log)
        self._controller.run_finished.connect(self._on_run_done)
        self._controller.run_failed.connect(self._on_run_error)

    def set_app(self, app) -> None:
        self.app = app
        self._controller.set_app(app)
        self._activity.set_app(app)

    def set_module_active(self, active: bool) -> None:
        self._module_active = bool(active)

    def set_maintenance_busy(self, owner) -> None:
        self._busy_owner = owner or ""
        self._sync_run_button()

    def _sync_run_button(self) -> None:
        if not widget_is_valid(self._run_btn):
            return
        self._run_btn.setEnabled(not self._busy_owner and not self._running and not self._starting)

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        desc = QLabel(
            "Runs the checked stages in sequence in the background (safe to switch tabs or modules). "
            "Windows Update installs and cleanup results are logged to run history; a maintenance report is generated at the end."
        )
        desc.setWordWrap(True)
        layout.addWidget(desc)

        self._checkpoint_bar = QFrame()
        self._checkpoint_bar.setObjectName("noticeBanner")
        chk_layout = QHBoxLayout(self._checkpoint_bar)
        chk_layout.setContentsMargins(10, 6, 10, 6)
        self._checkpoint_lbl = QLabel()
        self._checkpoint_lbl.setWordWrap(True)
        self._checkpoint_resume_btn = QPushButton("Resume remaining stages")
        self._checkpoint_resume_btn.setToolTip("Select remaining uncompleted stages and continue the run")
        self._checkpoint_resume_btn.clicked.connect(self._on_resume_checkpoint)
        self._checkpoint_dismiss_btn = QPushButton("Dismiss")
        self._checkpoint_dismiss_btn.setToolTip("Dismiss this notice and clear the previous run checkpoint")
        self._checkpoint_dismiss_btn.clicked.connect(self._on_dismiss_checkpoint)
        chk_layout.addWidget(self._checkpoint_lbl, 1)
        chk_layout.addWidget(self._checkpoint_resume_btn, 0)
        chk_layout.addWidget(self._checkpoint_dismiss_btn, 0)
        self._checkpoint_bar.setVisible(False)
        self._checkpoint_lbl.setVisible(False)
        layout.addWidget(self._checkpoint_bar)

        self._preflight_banner = QFrame()
        self._preflight_banner.setObjectName("noticeBanner")
        pf_layout = QHBoxLayout(self._preflight_banner)
        pf_layout.setContentsMargins(10, 5, 10, 5)
        self._preflight_lbl = QLabel("")
        self._preflight_lbl.setWordWrap(True)
        set_role(self._preflight_lbl, "statusWarning")
        pf_layout.addWidget(self._preflight_lbl, 1)
        self._preflight_banner.setVisible(False)
        layout.addWidget(self._preflight_banner)

        presets_row = QHBoxLayout()
        presets_row.setSpacing(6)
        presets_lbl = QLabel("Presets:")
        set_role(presets_lbl, "muted")
        presets_row.addWidget(presets_lbl)
        self._preset_defs = (
            ("Quick Apps", ("winget", "store")),
            ("Security & OS", ("wu",)),
            ("Full Monthly", ("wu", "winget", "store", "cleanup")),
            ("Deep Clean + DISM", ("wu", "winget", "store", "cleanup", "dism")),
        )
        self._preset_btns = []
        for pname, pstages in self._preset_defs:
            pbtn = QPushButton(pname)
            pbtn.setToolTip(f"Select stages: {', '.join(pstages)}")
            pbtn.clicked.connect(lambda _checked=False, s=pstages: self._apply_preset(s))
            presets_row.addWidget(pbtn)
            self._preset_btns.append(pbtn)
        presets_row.addStretch()
        layout.addLayout(presets_row)

        checks_row = QHBoxLayout()
        checks_row.setSpacing(6)
        self._chk_wu = QCheckBox("Windows Update")
        self._chk_wu.setChecked(True)
        self._chk_winget = QCheckBox("winget")
        self._chk_winget.setChecked(True)
        self._chk_store = QCheckBox("Microsoft Store")
        self._chk_store.setChecked(True)
        self._chk_cleanup = QCheckBox("Cleanup (safe)")
        self._chk_cleanup.setChecked(True)
        self._chk_dism = QCheckBox("DISM WinSxS cleanup")
        self._chk_dism.setChecked(False)
        self._stage_checks = (
            self._chk_wu, self._chk_winget, self._chk_store,
            self._chk_cleanup, self._chk_dism,
        )
        self._stage_badges: dict[str, QLabel] = {}
        stage_pairs = (
            ("wu", self._chk_wu),
            ("winget", self._chk_winget),
            ("store", self._chk_store),
            ("cleanup", self._chk_cleanup),
            ("dism", self._chk_dism),
        )
        for key, chk in stage_pairs:
            card = QFrame()
            card.setObjectName("card")
            card.setAccessibleName(f"{chk.text()} stage")
            c_lay = QVBoxLayout(card)
            c_lay.setContentsMargins(8, 5, 8, 5)
            c_lay.setSpacing(2)
            c_lay.addWidget(chk)
            badge = QLabel("○ Queued")
            set_role(badge, "muted")
            c_lay.addWidget(badge)
            self._stage_badges[key] = badge
            checks_row.addWidget(card, 1)
        layout.addLayout(checks_row)

        btn_row = QHBoxLayout()
        self._run_btn = QPushButton("Run All")
        self._run_btn.setObjectName("accentButton")
        self._pause_btn = QPushButton("Pause")
        self._pause_btn.setEnabled(False)
        self._pause_btn.setToolTip("Pause after the current stage finishes")
        self._pause_btn.clicked.connect(self._do_pause_toggle)
        self._skip_btn = QPushButton("Skip Stage")
        self._skip_btn.setEnabled(False)
        self._skip_btn.setToolTip("Skip the current stage and continue with remaining stages")
        self._skip_btn.clicked.connect(self._do_skip_stage)
        self._stop_btn = QPushButton("Stop")
        self._stop_btn.setObjectName("dangerButton")
        self._stop_btn.setEnabled(False)
        self._stop_btn.setToolTip("Lets the current package finish, then stops remaining stages")
        self._retry_failed_btn = QPushButton("Retry Failed")
        self._retry_failed_btn.setVisible(False)
        self._retry_failed_btn.clicked.connect(self._do_retry_failed)
        self._chk_dry_run = QCheckBox("Dry Run (Preview)")
        self._chk_dry_run.setToolTip("Preview which stages would run without installing anything")
        self._chk_dry_run.toggled.connect(self._on_dry_run_toggled)
        self._report_btn = QPushButton("Generate Maintenance Report")
        self._report_btn.setEnabled(False)
        self._open_logs_btn = QPushButton("Open Logs")
        self._open_logs_btn.setToolTip("Open the saved maintenance session logs folder")
        self._open_logs_btn.clicked.connect(self._do_open_logs)
        self._status_lbl = QLabel("")
        btn_row.addWidget(self._run_btn)
        btn_row.addWidget(self._pause_btn)
        btn_row.addWidget(self._skip_btn)
        btn_row.addWidget(self._stop_btn)
        btn_row.addWidget(self._retry_failed_btn)
        btn_row.addWidget(self._chk_dry_run)
        btn_row.addWidget(self._report_btn)
        btn_row.addWidget(self._open_logs_btn)
        btn_row.addStretch()
        btn_row.addWidget(self._status_lbl)
        layout.addLayout(btn_row)

        self._summary_strip = QFrame()
        self._summary_strip.setObjectName("card")
        sum_lay = QHBoxLayout(self._summary_strip)
        sum_lay.setContentsMargins(10, 5, 10, 5)
        self._summary_lbl = QLabel("")
        sum_lay.addWidget(self._summary_lbl, 1)
        self._summary_strip.setVisible(False)
        layout.addWidget(self._summary_strip)

        log_box = QWidget()
        log_lay = QVBoxLayout(log_box)
        log_lay.setContentsMargins(0, 0, 0, 0)
        log_lay.setSpacing(4)
        log_hdr = QHBoxLayout()
        self._log_toggle_btn = QPushButton("▾ Live Output")
        self._log_toggle_btn.setFlat(True)
        self._log_toggle_btn.clicked.connect(self._toggle_log)
        self._copy_log_btn = QPushButton("Copy Log")
        self._copy_log_btn.clicked.connect(self._copy_log)
        log_hdr.addWidget(self._log_toggle_btn)
        log_hdr.addStretch()
        log_hdr.addWidget(self._copy_log_btn)
        log_lay.addLayout(log_hdr)

        self._log = QPlainTextEdit()
        self._log.setReadOnly(True)
        self._log.setMaximumBlockCount(MAX_LOG_LINES)
        set_role(self._log, "mono")
        log_lay.addWidget(self._log, 1)

        self._activity = ActivityWidget()
        self._splitter = QSplitter(Qt.Orientation.Vertical)
        self._splitter.addWidget(log_box)
        self._splitter.addWidget(self._activity)
        self._splitter.setSizes([260, 220])
        layout.addWidget(self._splitter, 1)

        self._run_btn.clicked.connect(self._do_run)
        self._stop_btn.clicked.connect(self._do_stop)
        self._report_btn.clicked.connect(lambda: self._do_report(open_browser=True))
        self._watch = QTimer(self)
        self._watch.setInterval(5000)
        self._watch.timeout.connect(self._tick_watch)

    def _apply_preset(self, stages: tuple[str, ...]) -> None:
        if self._running:
            return
        stage_map = {
            "wu": self._chk_wu,
            "winget": self._chk_winget,
            "store": self._chk_store,
            "cleanup": self._chk_cleanup,
            "dism": self._chk_dism,
        }
        for key, chk in stage_map.items():
            chk.setChecked(key in stages)

    def _do_pause_toggle(self) -> None:
        if self._controller.snapshot.paused:
            self._controller.request_resume()
        else:
            self._controller.request_pause()

    def _do_skip_stage(self) -> None:
        self._controller.request_skip_stage()
        self._skip_btn.setEnabled(False)

    def _do_retry_failed(self) -> None:
        if self._running:
            return
        failed = tuple(
            stage for stage, st in self._controller.snapshot.stage_states
            if st in ("failed", "partial")
        )
        if not failed:
            return
        self._apply_preset(failed)
        self._retry_failed_btn.setVisible(False)
        self._do_run()

    def _on_dry_run_toggled(self, checked: bool) -> None:
        self._run_btn.setText("Preview Run All" if checked else "Run All")

    def _toggle_log(self) -> None:
        vis = not self._log.isVisible()
        self._log.setVisible(vis)
        self._log_toggle_btn.setText("▾ Live Output" if vis else "▸ Live Output (collapsed)")

    def _copy_log(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._log.toPlainText())
            self._status_lbl.setText("Live log copied to clipboard.")

    def _do_open_logs(self) -> None:
        folder = getattr(self.app, "app_data_dir", None)
        if not folder:
            return
        from pathlib import Path
        target = Path(folder) / "updates"
        target.mkdir(parents=True, exist_ok=True)
        try:
            os.startfile(str(target))  # noqa: S606
        except Exception:
            logger.warning("Could not open updates log folder %s", target, exc_info=True)

    def _update_stage_badges(self, snap: RunAllSnapshot) -> None:
        if not hasattr(self, "_stage_badges"):
            return
        state_map = dict(snap.stage_states)
        for key, badge in self._stage_badges.items():
            if not widget_is_valid(badge):
                continue
            st = state_map.get(key, "pending")
            text, role = _STAGE_BADGE_MAP.get(st, ("○ Queued", "muted"))
            badge.setText(text)
            set_role(badge, role)

    def refresh_preflight_banner(self) -> None:
        """Show fast COM-free environment warnings inline before the user clicks Run All."""
        if not widget_is_valid(self) or not hasattr(self, "_preflight_banner"):
            return
        try:
            from modules.updates.reboot_preflight import is_msi_installer_busy, read_power_status
            on_battery, pct = read_power_status()
            msi_busy = is_msi_installer_busy()
        except Exception:
            logger.debug("Fast preflight check failed", exc_info=True)
            return
        warns = []
        if on_battery is True:
            pct_s = f" ({pct}%)" if pct is not None else ""
            warns.append(f"Running on battery{pct_s} — AC power recommended for OS updates.")
        if msi_busy:
            warns.append("Another Windows Installer (MSI) setup is currently active.")
        if warns:
            self._preflight_lbl.setText(" · ".join(warns))
            self._preflight_banner.setVisible(True)
        else:
            self._preflight_banner.setVisible(False)

    def _set_stage_checks_enabled(self, enabled: bool) -> None:
        for c in self._stage_checks:
            c.setEnabled(enabled)

    def sync_from_controller(self) -> None:
        """Re-sync UI controls and buffered log from the persistent controller."""
        if not widget_is_valid(self):
            return
        snap = self._controller.snapshot
        self._update_stage_badges(snap)
        self.refresh_preflight_banner()
        self._running = snap.is_active
        self._set_stage_checks_enabled(not snap.is_active)
        self._sync_run_button()
        if snap.state == "cancelling":
            self._stop_btn.setEnabled(False)
            self._stop_btn.setText("Stopping…")
        elif snap.is_active:
            self._stop_btn.setEnabled(True)
            self._stop_btn.setText("Stop")
        else:
            self._stop_btn.setEnabled(False)
            self._stop_btn.setText("Stop")
        if snap.is_active:
            self._status_lbl.setText(format_running_status(snap.phase, snap.elapsed_s, snap.idle_s))
            set_role(self._status_lbl, "statusWarning" if snap.stalled else "")
        elif snap.summary:
            self._status_lbl.setText(snap.summary)
            if snap.state == "failed":
                set_role(self._status_lbl, "statusError")
            elif snap.reboot_required or snap.failures_count:
                set_role(self._status_lbl, "statusWarning")
            else:
                set_role(self._status_lbl, "")
        if self._controller.last_data:
            self._last_data = self._controller.last_data
            self._report_btn.setEnabled(True)
        lines = self._controller.log_lines
        if lines and not self._log.toPlainText().strip():
            self._log.setPlainText("\n".join(lines))

    def _selected_stages(self):
        stages = []
        if self._chk_wu.isChecked():
            stages.append("wu")
        if self._chk_winget.isChecked():
            stages.append("winget")
        if self._chk_store.isChecked():
            stages.append("store")
        if self._chk_cleanup.isChecked():
            stages.append("cleanup")
        if self._chk_dism.isChecked():
            stages.append("dism")
        return stages

    def _on_resume_checkpoint(self) -> None:
        if self._running or self._starting:
            return
        folder = getattr(self.app, "app_data_dir", None)
        run = run_checkpoint.unfinished(folder)
        if not run:
            return
        remaining = run_checkpoint.remaining_stages(run)
        if not remaining:
            self._on_dismiss_checkpoint()
            return
        stage_checkboxes = {
            "wu": self._chk_wu,
            "winget": self._chk_winget,
            "store": self._chk_store,
            "cleanup": self._chk_cleanup,
            "dism": self._chk_dism,
        }
        for s, chk in stage_checkboxes.items():
            chk.setChecked(s in remaining)
        run_checkpoint.clear(folder)
        self.refresh_checkpoint_note()
        self._do_run()

    def _on_dismiss_checkpoint(self) -> None:
        folder = getattr(self.app, "app_data_dir", None)
        if folder:
            run_checkpoint.clear(folder)
        self.refresh_checkpoint_note()

    def refresh_checkpoint_note(self) -> None:
        """Say so when the last run never finished, without blocking anything."""
        if not widget_is_valid(self):
            return
        folder = getattr(self.app, "app_data_dir", None)
        run = run_checkpoint.unfinished(folder)
        if run is None:
            self._checkpoint_lbl.setVisible(False)
            if hasattr(self, "_checkpoint_bar"):
                self._checkpoint_bar.setVisible(False)
            return

        remaining = run_checkpoint.remaining_stages(run)
        from modules.updates.stage_runners import STAGE_LABELS
        remaining_names = [STAGE_LABELS.get(s, s) for s in remaining]

        rows = run_checkpoint.item_summary(run)[-3:]
        base_text = (
            f"A previous maintenance run did not finish (context: {run.get('context') or 'unknown'}, "
            f"started {run.get('started') or 'unknown'})."
        )
        if rows:
            base_text += " Last recorded: " + "; ".join(rows) + "."
        if remaining_names:
            base_text += f" Remaining stages: {', '.join(remaining_names)}."
            if hasattr(self, "_checkpoint_resume_btn"):
                self._checkpoint_resume_btn.setVisible(True)
                self._checkpoint_resume_btn.setText(
                    f"Resume {len(remaining_names)} stage{'s' if len(remaining_names) > 1 else ''}"
                )
        else:
            if hasattr(self, "_checkpoint_resume_btn"):
                self._checkpoint_resume_btn.setVisible(False)

        self._checkpoint_lbl.setText(base_text)
        set_role(self._checkpoint_lbl, "statusWarning")
        self._checkpoint_lbl.setVisible(True)
        if hasattr(self, "_checkpoint_bar"):
            self._checkpoint_bar.setVisible(True)

    def _confirm_preflight(self) -> bool:
        """Show restart and previous-run evidence before anything installs."""
        from modules.updates.reboot_preflight import assess
        folder = getattr(self.app, "app_data_dir", None)
        try:
            preflight = assess(folder)
        except Exception:
            logger.warning("Could not build the run preflight", exc_info=True)
            return True
        if not preflight.should_ask:
            return True
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        if preflight.reasons and preflight.unfinished_run:
            box.setWindowTitle("Pending Restart & Incomplete Run")
            box.setText("A restart is pending, and a previous maintenance run did not finish.")
        elif preflight.reasons:
            box.setWindowTitle("Pending Restart Detected")
            box.setText("A Windows restart is pending.")
        else:
            box.setWindowTitle("Previous Run Incomplete")
            box.setText("A previous maintenance run did not finish.")
        box.setInformativeText("\n".join(preflight.evidence_lines()))

        resume_btn = None
        remaining = run_checkpoint.remaining_stages(preflight.unfinished_run) if preflight.unfinished_run else []
        if remaining and not preflight.reasons:
            from modules.updates.stage_runners import STAGE_LABELS
            lbl = ", ".join(STAGE_LABELS.get(s, s) for s in remaining)
            resume_btn = box.addButton(f"Resume remaining ({lbl})", QMessageBox.ButtonRole.ActionRole)

        run_anyway = box.addButton("Run all selected", QMessageBox.ButtonRole.AcceptRole)
        dismiss_btn = None
        if preflight.unfinished_run:
            dismiss_btn = box.addButton("Dismiss previous run", QMessageBox.ButtonRole.DestructiveRole)
        box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(resume_btn or run_anyway)
        box.exec()
        clicked = box.clickedButton()
        if clicked is resume_btn:
            self._on_resume_checkpoint()
            return False
        if clicked is dismiss_btn:
            run_checkpoint.clear(folder)
            self.refresh_checkpoint_note()
            return False
        return clicked is run_anyway

    def _do_run(self):
        if self.app is None or self._running or self._starting:
            return
        stages = self._selected_stages()
        if not stages:
            self._status_lbl.setText("Select at least one stage.")
            return
        self._starting = True
        self._sync_run_button()
        try:
            if not self._confirm_preflight():
                return
        finally:
            self._starting = False
            self._sync_run_button()

        self._running = True
        self._set_stage_checks_enabled(False)
        self._run_btn.setEnabled(False)
        self._stop_btn.setText("Stop")
        self._stop_btn.setEnabled(True)
        self._report_btn.setEnabled(False)
        self._log.clear()
        set_role(self._status_lbl, "")
        self._status_lbl.setText("Running…")
        self._phase = ""
        self._last_activity = time.monotonic()
        self._op_timer = QElapsedTimer()
        self._op_timer.start()
        self._watch.start()

        started = self._controller.start(stages, dry_run=self._chk_dry_run.isChecked())
        if not started:
            self._running = False
            self._watch.stop()
            self._set_stage_checks_enabled(True)
            self._sync_run_button()
            self._stop_btn.setEnabled(False)

    def _do_stop(self):
        self._controller.request_stop()
        if widget_is_valid(self._stop_btn):
            self._stop_btn.setEnabled(False)
            self._stop_btn.setText("Stopping…")

    def _on_snapshot(self, snap: RunAllSnapshot) -> None:
        if not widget_is_valid(self):
            return
        self._update_stage_badges(snap)
        self._running = snap.is_active
        if hasattr(self, "_pause_btn"):
            self._pause_btn.setEnabled(snap.is_active and snap.state != "cancelling")
            self._pause_btn.setText("Resume" if snap.paused else "Pause")
        if hasattr(self, "_skip_btn"):
            self._skip_btn.setEnabled(snap.state == "running")
        if snap.state == "cancelling":
            self._stop_btn.setEnabled(False)
            self._stop_btn.setText("Stopping…")
        if snap.is_active:
            self._status_lbl.setText(format_running_status(snap.phase, snap.elapsed_s, snap.idle_s))
            set_role(self._status_lbl, "statusWarning" if (snap.stalled or snap.paused) else "")
        else:
            failed_stages = [s for s, st in snap.stage_states if st in ("failed", "partial")]
            if hasattr(self, "_retry_failed_btn"):
                self._retry_failed_btn.setVisible(bool(failed_stages))
                if failed_stages:
                    self._retry_failed_btn.setText(f"Retry {len(failed_stages)} Failed Stage(s)")

    def _on_log(self, line: str) -> None:
        """Show log lines; turn 'Phase: x' markers into the running status."""
        if not widget_is_valid(self):
            return
        self._last_activity = time.monotonic()
        if line.startswith("Phase: "):
            self._phase = line[len("Phase: "):].strip().capitalize()
            self._update_running_status()
            return
        self._log.appendPlainText(line)

    def _update_running_status(self) -> None:
        if not widget_is_valid(self) or not self._running or self._op_timer is None:
            return
        elapsed = self._op_timer.elapsed() / 1000
        idle = time.monotonic() - self._last_activity
        self._status_lbl.setText(format_running_status(self._phase, elapsed, idle))
        set_role(self._status_lbl, "statusWarning" if idle >= STALL_AFTER_S else "")

    def _tick_watch(self) -> None:
        self._update_running_status()

    def _is_visible_to_user(self) -> bool:
        if not self._module_active or not self.isVisible():
            return False
        win = self.window()
        if win is not None and hasattr(win, "isActiveWindow"):
            try:
                return bool(win.isActiveWindow())
            except Exception:
                logger.warning("_is_visible_to_user: falling back after an error", exc_info=True)
                return True
        return True

    def _on_run_done(self, data: dict, cancelled: bool = False) -> None:
        if not widget_is_valid(self):
            return
        self._activity.refresh()
        self._running = False
        self._watch.stop()
        self._set_stage_checks_enabled(True)
        self._run_btn.setEnabled(not self._busy_owner)
        self._stop_btn.setText("Stop")
        self._stop_btn.setEnabled(False)
        self._report_btn.setEnabled(True)
        set_role(self._status_lbl, "")
        self._last_data = self._normalize_data(data)
        from modules.updates.stage_runners import outstanding_text
        self._log.setPlainText(outstanding_text(data.get("outstanding") or {}) + "\n\n" + self._log.toPlainText())
        held = len(self._last_data.get("wu_held") or [])
        held_note = f" {held} AMD display driver update(s) held on purpose." if held else ""
        failures = self._last_data.get("failures", [])
        self._status_lbl.setText(("Stopped -- the stages already run are reported."
                                  if cancelled else f"Run incomplete: {len(failures)} problem(s)." if failures
                                  else "Run complete.") + held_note)
        if hasattr(self, "_summary_strip") and hasattr(self, "_summary_lbl"):
            wu_n = int(self._last_data.get("wu_installed") or 0)
            apps_n = int(self._last_data.get("apps_confirmed") or 0)
            freed_mb = (int(self._last_data.get("cleanup_freed") or 0)) / (1024 * 1024)
            elapsed_s = int(self._controller.snapshot.elapsed_s)
            mins, secs = divmod(elapsed_s, 60)
            self._summary_lbl.setText(
                f"Summary — WU installed: {wu_n}  ·  Apps updated: {apps_n}  ·  "
                f"Problems: {len(failures)}  ·  Freed: {freed_mb:.1f} MB  ·  Duration: {mins}m {secs:02d}s"
            )
            self._summary_strip.setVisible(True)

        folder = getattr(self.app, "app_data_dir", None)
        if folder is not None:
            from modules.updates.history_writer import append_run
            append_run(
                folder,
                freed_bytes=self._last_data.get("cleanup_freed", 0),
                updates_installed=self._last_data.get("wu_installed", 0),
                winget_count=self._last_data.get("apps_confirmed"),
                apps_need_you=self._last_data.get("apps_need_you"),
                machine_restart_pending=self._last_data.get("machine_restart_pending"),
                pending_restart=self._last_data.get("wu_pending_restart", 0),
            )

        self._do_report(open_browser=self._is_visible_to_user())
        self._maybe_toast()

    def _on_run_error(self, err: str) -> None:
        if not widget_is_valid(self):
            return
        self._activity.refresh()
        self._running = False
        self._watch.stop()
        self._set_stage_checks_enabled(True)
        self._run_btn.setEnabled(not self._busy_owner)
        self._stop_btn.setText("Stop")
        self._stop_btn.setEnabled(False)
        set_role(self._status_lbl, "statusError")
        self._status_lbl.setText(f"Error: {err}")
        self._log.appendPlainText(f"Error: {err}")

    def _normalize_data(self, data: dict) -> dict:
        from modules.updates.stage_runners import normalize_stage_data
        return normalize_stage_data(data)

    def _do_report(self, open_browser: bool = True):
        if self.app is None:
            return
        folder = getattr(self.app, "app_data_dir", None)
        if folder is None:
            return
        from modules.updates.history_writer import load_history
        from modules.updates.report_generator import render_update_report_html, write_report

        history = load_history(folder)
        html_text = render_update_report_html(self._last_data, history)
        path = write_report(folder, html_text)
        self._report_btn.setEnabled(True)
        if path is None:
            self._log.appendPlainText("Report not written — low disk space (see log for details).")
            return
        self._last_report_path = str(path)
        self._controller.set_report_path(self._last_report_path)
        self._log.appendPlainText(f"Report written: {path}")
        if open_browser:
            try:
                os.startfile(path)  # noqa: S606 — user-initiated, opening our own report
            except Exception:
                logger.warning("Could not auto-open report %s", path, exc_info=True)

    def _maybe_toast(self):
        if self._op_timer is None or self.app is None:
            return
        if self._op_timer.elapsed() <= 20_000:
            return
        cfg = getattr(self.app, "config", None)
        if cfg is not None and not cfg.get("app.toast_on_long_ops", True):
            return
        bus = getattr(self.app, "event_bus", None)
        if bus is None:
            return
        from core.events import NOTIFY_BALLOON, BalloonNotifyData
        from modules.updates.unattended_runner import completion_message
        bus.publish(
            NOTIFY_BALLOON,
            BalloonNotifyData(
                title="Maintenance run complete",
                message=completion_message(self._last_data, "Updates module",
                                           self._last_data.get("machine_restart_pending"),
                                           self._last_data.get("failures")),
            ),
        )

    def _cancel_all(self) -> None:
        self._watch.stop()
        self._controller.shutdown()
