"""Updates > Settings tab."""
import os
import html
import subprocess
import sys
from typing import List

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel, QTableWidget,
    QHeaderView, QTableWidgetItem, QCheckBox,
    QTimeEdit,
    QComboBox, QLineEdit, QMessageBox, QGroupBox, QScrollArea, QSpinBox,
)
from PyQt6.QtCore import QThreadPool, QTime, QUrl
from PyQt6.QtGui import QColor, QDesktopServices


from core.admin_utils import is_admin
from ui.table_style import apply_table_style
from core.system_paths import cmd_exe
from core.worker import Worker
from .exclusions_ui import ExclusionsEditor
from core.table_ui import centered_item, set_role
from core.widget_life import widget_is_valid
import logging
from core.semantic_colors import semantic
logger = logging.getLogger(__name__)


_widget_valid = widget_is_valid

from modules.updates.updates_common import (
    UNATTENDED_TASK_NAME, LEGACY_TASK_NAME,
)

class _UpdateSettingsTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.app = None
        self._setup_ui()

    def set_app(self, app) -> None:
        self.app = app
        self._load()

    def _setup_ui(self):
        outer = QVBoxLayout(self)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        layout = QVBoxLayout(inner)

        layout.addWidget(self._build_general_box())
        layout.addWidget(self._build_owner_box())
        layout.addWidget(self._build_policy_box())
        layout.addWidget(self._build_pause_box())
        layout.addWidget(self._build_health_box())
        layout.addWidget(self._build_block_box())
        layout.addWidget(self._build_sched_box())
        layout.addWidget(self._build_legacy_box())

        layout.addStretch()
        scroll.setWidget(inner)
        outer.addWidget(scroll)

    def _build_general_box(self) -> QGroupBox:
        general_box = QGroupBox("General")
        general_lay = QVBoxLayout(general_box)
        self._chk_verify = QCheckBox("Verify versions after updating and report confirmed/unchanged")
        self._chk_restore = QCheckBox("Create a System Restore point before installing Windows updates")
        self._chk_restore_apps = QCheckBox(
            "Create a System Restore point before app and Store update batches")
        self._chk_restore_apps.setToolTip(
            "Off by default. winget and the Store provide no rollback; enabling this "
            "asks Windows for a checkpoint before each batch and refuses the batch if "
            "the checkpoint cannot be created.")
        self._chk_drivers = QCheckBox("Include driver updates from Windows Update")
        self._chk_allow_feature = QCheckBox(
            "Let Run All and unattended runs install feature upgrades (Windows 11 versions)")
        self._chk_allow_optional = QCheckBox(
            "Let Run All and unattended runs install optional updates (previews, .NET)")
        self._chk_allow_drivers = QCheckBox(
            "Let Run All and unattended runs install driver updates (not recommended)")
        self._chk_allow_drivers.setToolTip(
            "Off by default. Driver offers are approved per device in Driver "
            "Manager instead; this opts automated runs into installing them anyway.")
        general_lay.addWidget(self._chk_verify)
        general_lay.addWidget(self._chk_restore)
        general_lay.addWidget(self._chk_restore_apps)
        general_lay.addWidget(self._chk_drivers)
        general_lay.addWidget(self._chk_allow_feature)
        general_lay.addWidget(self._chk_allow_optional)
        general_lay.addWidget(self._chk_allow_drivers)
        stale_row = QHBoxLayout()
        stale_label = QLabel("Flag results as stale after")
        self._stale_hours = QSpinBox()
        self._stale_hours.setRange(1, 8760)
        self._stale_hours.setSuffix(" hours")
        self._stale_hours.setValue(4)
        stale_label.setBuddy(self._stale_hours)
        stale_row.addWidget(stale_label)
        stale_row.addWidget(self._stale_hours)
        stale_row.addStretch()
        general_lay.addLayout(stale_row)
        self._stale_hours.valueChanged.connect(lambda value: self._set_cfg("updates.stale_hours", value))
        self._chk_verify.toggled.connect(lambda v: self._set_cfg("updates.verify_after_update", v))
        self._chk_restore.toggled.connect(lambda v: self._set_cfg("updates.restore_point_before_install", v))
        self._chk_restore_apps.toggled.connect(
            lambda v: self._set_cfg("updates.restore_point_before_app_updates", v))
        self._chk_drivers.toggled.connect(lambda v: self._set_cfg("updates.wu_include_drivers", v))
        self._chk_allow_feature.toggled.connect(
            lambda v: self._set_cfg("updates.allow_feature_updates", v))
        self._chk_allow_optional.toggled.connect(
            lambda v: self._set_cfg("updates.allow_optional_updates", v))
        self._chk_allow_drivers.toggled.connect(
            lambda v: self._set_cfg("updates.allow_auto_drivers", v))
        return general_box

    def _build_owner_box(self) -> QGroupBox:
        owner_box = QGroupBox("Update source & ownership")
        owner_lay = QVBoxLayout(owner_box)
        owner_desc = QLabel(
            "Where these updates come from: a WSUS server, Windows Update for "
            "Business policy, or an MDM enrollment. A key that cannot be read is "
            "reported, never treated as unmanaged."
        )
        owner_desc.setWordWrap(True)
        self._owner_table = QTableWidget(0, 3)
        self._owner_table.setHorizontalHeaderLabels(["Item", "Value", "Source"])
        self._owner_table.horizontalHeader().setStretchLastSection(False)
        for col in range(3):
            self._owner_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
        self._owner_table.setColumnWidth(0, 180)
        self._owner_table.setColumnWidth(1, 240)
        self._owner_table.setColumnWidth(2, 160)
        self._owner_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._owner_table.setMaximumHeight(220)
        apply_table_style(self._owner_table)
        owner_row = QHBoxLayout()
        self._owner_refresh_btn = QPushButton("Refresh ownership")
        self._owner_refresh_btn.clicked.connect(self._load_ownership)
        owner_row.addWidget(self._owner_refresh_btn)
        owner_row.addStretch()
        owner_lay.addWidget(owner_desc)
        owner_lay.addWidget(self._owner_table)
        owner_lay.addLayout(owner_row)
        return owner_box

    def _build_policy_box(self) -> QGroupBox:
        policy_box = QGroupBox("Windows Update policy (deferrals, pause, deadlines)")
        policy_lay = QVBoxLayout(policy_box)
        policy_desc = QLabel(
            "Read from the local policy, MDM and Windows Update settings keys. "
            "Every row says where its value comes from; a refused key is reported, "
            "never shown as 'not configured'."
        )
        policy_desc.setWordWrap(True)
        self._policy_table = QTableWidget(0, 3)
        self._policy_table.setHorizontalHeaderLabels(["Setting", "Effective value", "Source"])
        self._policy_table.horizontalHeader().setStretchLastSection(False)
        for col in range(3):
            self._policy_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
        self._policy_table.setColumnWidth(0, 200)
        self._policy_table.setColumnWidth(1, 220)
        self._policy_table.setColumnWidth(2, 160)
        self._policy_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._policy_table.setMaximumHeight(240)
        apply_table_style(self._policy_table)
        policy_row = QHBoxLayout()
        self._policy_refresh_btn = QPushButton("Refresh policy")
        self._policy_refresh_btn.clicked.connect(self._load_policy)
        policy_row.addWidget(self._policy_refresh_btn)
        policy_row.addStretch()

        # Local power-user policy controls (writes HKLM\...\Policies\WindowsUpdate)
        ctrl_row = QHBoxLayout()
        self._exclude_drivers_chk = QCheckBox("Exclude driver updates from Windows quality updates")
        self._exclude_drivers_chk.setToolTip(
            "Sets ExcludeWUDriversInQualityUpdate=1 in local policy so Windows Update "
            "does not overwrite manually installed GPU/audio/chipset drivers."
        )
        self._exclude_drivers_chk.clicked.connect(self._on_toggle_exclude_drivers)
        ctrl_row.addWidget(self._exclude_drivers_chk)
        ctrl_row.addStretch()

        pin_row = QHBoxLayout()
        pin_row.addWidget(QLabel("Pin target release:"))
        self._target_release_edit = QLineEdit()
        self._target_release_edit.setPlaceholderText("e.g. 25H2 or 26H2")
        self._target_release_edit.setMaximumWidth(140)
        self._target_release_apply_btn = QPushButton("Pin release")
        self._target_release_apply_btn.setToolTip(
            "Sets TargetReleaseVersionInfo in local policy to stay on this feature release."
        )
        self._target_release_apply_btn.clicked.connect(self._on_apply_target_release)
        self._target_release_clear_btn = QPushButton("Clear pin")
        self._target_release_clear_btn.clicked.connect(self._on_clear_target_release)
        pin_row.addWidget(self._target_release_edit)
        pin_row.addWidget(self._target_release_apply_btn)
        pin_row.addWidget(self._target_release_clear_btn)
        pin_row.addStretch()

        policy_lay.addWidget(policy_desc)
        policy_lay.addWidget(self._policy_table)
        policy_lay.addLayout(policy_row)
        policy_lay.addLayout(ctrl_row)
        policy_lay.addLayout(pin_row)
        return policy_box

    def _build_pause_box(self) -> QGroupBox:
        pause_box = QGroupBox("Pause Windows Update")
        pause_lay = QVBoxLayout(pause_box)
        pause_desc = QLabel(
            "Writes the same UX pause values Windows Settings uses. Pausing is "
            "reversible with Resume; Windows enforces a 35-day maximum. It needs "
            "administrator rights.")
        pause_desc.setWordWrap(True)
        self._pause_status = QLabel("")
        self._pause_status.setWordWrap(True)
        pause_row = QHBoxLayout()
        pause_row.addWidget(QLabel("Pause for"))
        self._pause_days = QSpinBox()
        self._pause_days.setRange(1, 35)
        self._pause_days.setSuffix(" days")
        self._pause_days.setValue(7)
        self._pause_btn = QPushButton("Pause updates")
        self._resume_btn = QPushButton("Resume updates")
        self._pause_btn.clicked.connect(self._do_pause)
        self._resume_btn.clicked.connect(self._do_resume)
        pause_row.addWidget(self._pause_days)
        pause_row.addWidget(self._pause_btn)
        pause_row.addWidget(self._resume_btn)
        pause_row.addStretch()
        pause_lay.addWidget(pause_desc)
        pause_lay.addWidget(self._pause_status)
        pause_lay.addLayout(pause_row)
        return pause_box

    def _build_health_box(self) -> QGroupBox:
        health_box = QGroupBox("Windows Update services")
        health_lay = QVBoxLayout(health_box)
        health_desc = QLabel(
            "Read-only state of the services a Windows Update scan or install "
            "depends on. A stopped service, or a refusal to read one, is listed "
            "with its reason.")
        health_desc.setWordWrap(True)
        self._wu_health_table = QTableWidget(0, 4)
        self._wu_health_table.setHorizontalHeaderLabels(
            ["Service", "State", "Start type", "Detail"])
        for c in range(4):
            self._wu_health_table.horizontalHeader().setSectionResizeMode(
                c, QHeaderView.ResizeMode.Interactive)
        self._wu_health_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._wu_health_table.setMaximumHeight(190)
        apply_table_style(self._wu_health_table)
        self._wu_health_refresh_btn = QPushButton("Refresh services")
        self._wu_health_refresh_btn.clicked.connect(self._refresh_wu_health)
        self._wu_health_start_btn = QPushButton("Start faulted services")
        self._wu_health_start_btn.setToolTip(
            "Starts any Automatic Windows Update service that is currently stopped."
        )
        self._wu_health_start_btn.clicked.connect(self._start_faulted_services)
        self._wu_health_start_btn.setEnabled(False)
        self._wu_repair_cache_btn = QPushButton("Repair WU cache…")
        self._wu_repair_cache_btn.setToolTip(
            "Stops WU services, renames SoftwareDistribution and catroot2 to timestamped "
            ".bak backups (reversible), and restarts services to fix stuck updates."
        )
        self._wu_repair_cache_btn.clicked.connect(self._repair_wu_cache)
        health_row = QHBoxLayout()
        health_row.addWidget(self._wu_health_refresh_btn)
        health_row.addWidget(self._wu_health_start_btn)
        health_row.addWidget(self._wu_repair_cache_btn)
        health_row.addStretch()
        health_lay.addWidget(health_desc)
        health_lay.addWidget(self._wu_health_table)
        health_lay.addLayout(health_row)
        return health_box

    def _build_block_box(self) -> QGroupBox:
        block_box = QGroupBox("Blocklist")
        block_lay = QVBoxLayout(block_box)
        block_desc = QLabel(
            "Exclude a winget package id (e.g. Microsoft.Teams) or text from a "
            "Windows Update title (e.g. Radeon). '*' works as a wildcard. Matching packages "
            "and updates appear under Excluded offers and are not installed until the exclusion expires."
        )
        block_desc.setWordWrap(True)
        block_lay.addWidget(block_desc)
        self._exclusions_editor = ExclusionsEditor()
        block_lay.addWidget(self._exclusions_editor)
        return block_box

    def _build_sched_box(self) -> QGroupBox:
        sched_box = QGroupBox("Scheduled Unattended Maintenance")
        sched_lay = QVBoxLayout(sched_box)
        sched_desc = QLabel(
            "Creates a Task Scheduler entry that runs this app headlessly (--unattended) "
            "with the checked stages, on a recurring schedule."
        )
        sched_desc.setWordWrap(True)
        sched_lay.addWidget(sched_desc)

        stages_row = QHBoxLayout()
        self._sched_wu = QCheckBox("Windows Update")
        self._sched_winget = QCheckBox("winget")
        self._sched_store = QCheckBox("Microsoft Store")
        self._sched_cleanup = QCheckBox("Cleanup (safe)")
        self._sched_dism = QCheckBox("DISM WinSxS")
        for c in (self._sched_wu, self._sched_winget, self._sched_store, self._sched_cleanup, self._sched_dism):
            stages_row.addWidget(c)
        stages_row.addStretch()
        sched_lay.addLayout(stages_row)

        interval_row = QHBoxLayout()
        interval_row.addWidget(QLabel("Every"))
        self._sched_days = QSpinBox()
        self._sched_days.setRange(1, 90)
        self._sched_days.setValue(7)
        interval_row.addWidget(self._sched_days)
        interval_row.addWidget(QLabel("day(s) at"))
        self._sched_time = QTimeEdit(QTime(3, 0))
        interval_row.addWidget(self._sched_time)
        interval_row.addStretch()
        sched_lay.addLayout(interval_row)

        sched_btn_row = QHBoxLayout()
        self._sched_save_btn = QPushButton("Create / Update Task")
        self._sched_remove_btn = QPushButton("Remove Task")
        self._sched_run_btn = QPushButton("Run Now")
        self._sched_health_refresh_btn = QPushButton("Refresh Task Health")
        self._sched_save_btn.clicked.connect(self._save_schedule)
        self._sched_remove_btn.clicked.connect(self._remove_schedule)
        self._sched_run_btn.clicked.connect(self._run_schedule_now)
        self._sched_health_refresh_btn.clicked.connect(self._refresh_task_health)
        sched_btn_row.addWidget(self._sched_save_btn)
        sched_btn_row.addWidget(self._sched_remove_btn)
        sched_btn_row.addWidget(self._sched_run_btn)
        sched_btn_row.addWidget(self._sched_health_refresh_btn)
        sched_btn_row.addStretch()
        sched_lay.addLayout(sched_btn_row)
        self._sched_status_lbl = QLabel("")
        sched_lay.addWidget(self._sched_status_lbl)
        self._task_health_lbl = QLabel("Task health: not checked yet.")
        self._task_health_lbl.setWordWrap(True)
        sched_lay.addWidget(self._task_health_lbl)
        self._task_copy_lbl = QLabel("")
        self._task_copy_lbl.setWordWrap(True)
        sched_lay.addWidget(self._task_copy_lbl)
        self._task_copy_btn = QPushButton("Update task to this copy")
        self._task_copy_btn.hide()
        self._task_copy_btn.clicked.connect(self._save_schedule)
        sched_lay.addWidget(self._task_copy_btn)
        self._latest_report_lbl = QLabel("")
        self._latest_report_lbl.linkActivated.connect(lambda link: QDesktopServices.openUrl(QUrl(link)))
        sched_lay.addWidget(self._latest_report_lbl)
        return sched_box

    def _build_legacy_box(self) -> QGroupBox:
        legacy_box = QGroupBox("Quick winget Auto-Update (legacy)")
        legacy_lay = QVBoxLayout(legacy_box)
        legacy_desc = QLabel("A simpler task that silently runs 'winget upgrade --all' on a schedule.")
        legacy_desc.setWordWrap(True)
        legacy_lay.addWidget(legacy_desc)
        legacy_row = QHBoxLayout()
        legacy_row.addWidget(QLabel("Time:"))
        self._legacy_time = QTimeEdit(QTime(9, 0))
        legacy_row.addWidget(self._legacy_time)
        legacy_row.addWidget(QLabel("Frequency:"))
        self._legacy_freq = QComboBox()
        self._legacy_freq.addItems(["Daily", "Weekly"])
        legacy_row.addWidget(self._legacy_freq)
        legacy_row.addStretch()
        legacy_lay.addLayout(legacy_row)
        legacy_btn_row = QHBoxLayout()
        self._legacy_save_btn = QPushButton("Save")
        self._legacy_remove_btn = QPushButton("Remove")
        self._legacy_save_btn.clicked.connect(self._save_legacy)
        self._legacy_remove_btn.clicked.connect(self._remove_legacy)
        legacy_btn_row.addWidget(self._legacy_save_btn)
        legacy_btn_row.addWidget(self._legacy_remove_btn)
        legacy_btn_row.addStretch()
        legacy_lay.addLayout(legacy_btn_row)
        self._legacy_status_lbl = QLabel("")
        legacy_lay.addWidget(self._legacy_status_lbl)
        return legacy_box

    def _set_cfg(self, key: str, value) -> None:
        if self.app is not None:
            self.app.config.set(key, value)
            # Explicit flush (not just the debounced autosave) — these settings
            # can be read moments later by a separate --unattended process
            # (via "Run Now" or the scheduled task itself), which loads
            # config.json fresh from disk and would otherwise race the
            # in-process autosave timer.
            self.app.config.save()

    def _load(self) -> None:
        if self.app is None:
            return
        self._stale_hours.blockSignals(True)
        self._stale_hours.setValue(self.app.config.get("updates.stale_hours", 4))
        self._stale_hours.blockSignals(False)
        for chk, key, default in (
            (self._chk_verify, "updates.verify_after_update", True),
            (self._chk_restore, "updates.restore_point_before_install", True),
            (self._chk_restore_apps, "updates.restore_point_before_app_updates", False),
            (self._chk_drivers, "updates.wu_include_drivers", False),
            (self._chk_allow_feature, "updates.allow_feature_updates", False),
            (self._chk_allow_optional, "updates.allow_optional_updates", False),
            (self._chk_allow_drivers, "updates.allow_auto_drivers", False),
        ):
            chk.blockSignals(True)
            chk.setChecked(self.app.config.get(key, default))
            chk.blockSignals(False)

        self._exclusions_editor.load(self.app)

        stages = set(self.app.config.get("updates.unattended_stages", ["wu", "winget", "cleanup"]))
        self._sched_wu.setChecked("wu" in stages)
        self._sched_winget.setChecked("winget" in stages)
        self._sched_store.setChecked("store" in stages)
        self._sched_cleanup.setChecked("cleanup" in stages)
        self._sched_dism.setChecked("dism" in stages)
        self._sched_days.setValue(int(self.app.config.get("updates.unattended_interval_days", 7)))
        time_str = self.app.config.get("updates.unattended_time", "03:00")
        try:
            h, m = (int(x) for x in time_str.split(":"))
            self._sched_time.setTime(QTime(h, m))
        except Exception:
            logger.warning("Ignored bad saved unattended time %r", time_str)

        self._refresh_task_health()
        self._load_ownership()
        self._load_policy()
        self._refresh_pause_label()
        self._refresh_wu_health()

    def _refresh_pause_label(self) -> None:
        from modules.updates.update_pause import read_pause
        expiry, reason = read_pause()
        if reason:
            self._pause_status.setText(reason)
        elif expiry:
            self._pause_status.setText(f"Updates are paused until {expiry}.")
        else:
            self._pause_status.setText("Updates are not paused by these settings.")

    def _refresh_wu_health(self) -> None:
        from modules.updates.wu_health import problems, read_all
        rows = read_all()
        self._wu_health_rows = rows
        fault_names = {r["service"] for r in problems(rows)}
        startable = [
            r for r in rows
            if r["service"] in fault_names
            and not r.get("error")
            and r.get("start_type") != "Disabled"
            and r.get("state") != "Running"
        ]
        if hasattr(self, "_wu_health_start_btn"):
            self._wu_health_start_btn.setEnabled(bool(startable) and is_admin())
        self._wu_health_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            is_fault = row["service"] in fault_names
            if row.get("error"):
                detail = row["error"]
            elif row["state"] == "Running":
                detail = "Running"
            elif row.get("start_type") == "Manual":
                detail = "Idle (demand-start)"
            elif row.get("start_type") == "Disabled":
                detail = "Disabled — Windows Update may fail"
            else:
                detail = "Stopped (expected running)"
            values = [row["label"], row["state"], row["start_type"], detail]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if is_fault:
                    item.setForeground(QColor(semantic("warning")))
                self._wu_health_table.setItem(row_index, col, item)

    def _start_faulted_services(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Start Windows Update services",
                "Starting Windows services requires administrator rights.")
            return
        from modules.updates.wu_health import problems, start_service
        rows = getattr(self, "_wu_health_rows", [])
        targets = [
            r for r in problems(rows)
            if not r.get("error") and r.get("start_type") != "Disabled" and r.get("state") != "Running"
        ]
        if not targets:
            self._refresh_wu_health()
            return
        errors = []
        for row in targets:
            ok, msg = start_service(row["service"])
            if not ok:
                errors.append(msg)
        self._refresh_wu_health()
        if errors:
            QMessageBox.warning(self, "Start Windows Update services", "\n".join(errors))

    def _repair_wu_cache(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Repair Windows Update cache",
                "Resetting SoftwareDistribution and catroot2 requires administrator rights.")
            return
        reply = QMessageBox.question(
            self, "Repair Windows Update cache",
            "This will stop Windows Update services (wuauserv, bits, cryptsvc, msiserver), "
            "rename SoftwareDistribution and catroot2 to timestamped .bak backups, and "
            "restart the services.\n\nNo files are deleted; Windows rebuilds fresh caches "
            "on the next scan. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._wu_repair_cache_btn.setEnabled(False)
        self._wu_repair_cache_btn.setText("Repairing…")

        def _run(_worker):
            from modules.updates.wu_repair import reset_wu_cache
            return reset_wu_cache()

        def _done(result):
            if not _widget_valid(self._wu_repair_cache_btn):
                return
            self._wu_repair_cache_btn.setEnabled(True)
            self._wu_repair_cache_btn.setText("Repair WU cache…")
            self._refresh_wu_health()
            if result.ok:
                QMessageBox.information(self, "Repair Windows Update cache", result.summary)
            else:
                detail = "\n".join(result.errors[:6])
                QMessageBox.warning(
                    self, "Repair Windows Update cache",
                    f"{result.summary}\n\n{detail}" if detail else result.summary,
                )

        def _err(msg: str):
            if not _widget_valid(self._wu_repair_cache_btn):
                return
            self._wu_repair_cache_btn.setEnabled(True)
            self._wu_repair_cache_btn.setText("Repair WU cache…")
            QMessageBox.warning(self, "Repair Windows Update cache", msg)

        w = Worker(_run)
        w.signals.result.connect(_done)
        w.signals.error.connect(_err)
        def _cleanup(_w=w):
            if getattr(self, "_repair_worker", None) is _w:
                self._repair_worker = None
            if hasattr(self, "_workers") and _w in self._workers:
                self._workers.remove(_w)
        w.signals.finished.connect(_cleanup)
        if not hasattr(self, "_workers"):
            self._workers = []
        self._workers.append(w)
        self._repair_worker = w
        QThreadPool.globalInstance().start(w)

    def _cancel_all(self) -> None:
        from core.worker import retire
        workers = getattr(self, "_workers", None)
        if workers is not None:
            retire(workers)
        if getattr(self, "_repair_worker", None) is not None:
            retire([self._repair_worker])  # keeps it alive until its own finished
            self._repair_worker = None

    def _do_pause(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Pause Windows Update",
                "Pausing Windows Update needs administrator rights. Restart this "
                "app as administrator.")
            return
        days = self._pause_days.value()
        reply = QMessageBox.question(
            self, "Pause Windows Update",
            f"Pause feature and quality updates for {days} day(s)?\n\n"
            "Windows will not install updates until the pause expires or you "
            "press Resume. Security updates may still be delivered by policy.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        from modules.updates.update_pause import pause_updates
        ok, message = pause_updates(days)
        self._pause_status.setText(message)
        if not ok:
            QMessageBox.warning(self, "Pause Windows Update", message)
        self._load_policy()

    def _do_resume(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Resume Windows Update",
                "Changing the pause needs administrator rights. Restart this app "
                "as administrator.")
            return
        from modules.updates.update_pause import resume_updates
        ok, message = resume_updates()
        self._pause_status.setText(message)
        if not ok:
            QMessageBox.warning(self, "Resume Windows Update", message)
        self._load_policy()

    def _render_readonly_rows(self, table, rows) -> None:
        table.setRowCount(len(rows))
        for row, entry in enumerate(rows):
            table.setItem(row, 0, QTableWidgetItem(entry.label))
            value = QTableWidgetItem(entry.value)
            if entry.note:
                value.setToolTip(entry.note)
            table.setItem(row, 1, value)
            table.setItem(row, 2, QTableWidgetItem(entry.source or "—"))

    def _load_ownership(self) -> None:
        from modules.updates.update_ownership import read_ownership
        try:
            rows = read_ownership().rows
        except Exception as e:
            logger.warning("Could not read the update ownership", exc_info=True)
            self._owner_table.setRowCount(1)
            self._owner_table.setItem(0, 0, centered_item("Ownership read failed"))
            self._owner_table.setItem(0, 1, centered_item(str(e)))
            self._owner_table.setItem(0, 2, centered_item("unreadable"))
            return
        self._render_readonly_rows(self._owner_table, rows)

    def _load_policy(self) -> None:
        """Render the effective Windows Update policy with its provenance."""
        from modules.updates.update_policy import read_policy
        try:
            policy = read_policy()
            rows = policy.rows
        except Exception as e:
            logger.warning("Could not read the Windows Update policy", exc_info=True)
            self._policy_table.setRowCount(1)
            self._policy_table.setItem(0, 0, centered_item("Policy read failed"))
            self._policy_table.setItem(0, 1, centered_item(str(e)))
            self._policy_table.setItem(0, 2, centered_item("unreadable"))
            return
        self._render_readonly_rows(self._policy_table, rows)
        if hasattr(self, "_exclude_drivers_chk"):
            drv_row = next((r for r in rows if r.label == "Drivers in quality updates"), None)
            self._exclude_drivers_chk.setChecked(bool(drv_row and drv_row.value == "excluded"))
        if hasattr(self, "_target_release_edit"):
            self._target_release_edit.setText(policy.target_release or "")

    def _on_toggle_exclude_drivers(self, checked: bool) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Windows Update policy",
                "Changing local Windows Update policy requires administrator rights.")
            self._load_policy()
            return
        from modules.updates.update_policy import set_exclude_wu_drivers
        ok, msg = set_exclude_wu_drivers(bool(checked))
        if not ok:
            QMessageBox.warning(self, "Windows Update policy", msg)
        self._load_policy()

    def _on_apply_target_release(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Pin target release",
                "Changing local Windows Update policy requires administrator rights.")
            return
        version = self._target_release_edit.text().strip()
        if not version:
            QMessageBox.information(self, "Pin target release", "Enter a release such as 24H2, 25H2, or 26H2.")
            return
        from modules.updates.update_policy import set_target_release
        ok, msg = set_target_release(version)
        if not ok:
            QMessageBox.warning(self, "Pin target release", msg)
        self._load_policy()

    def _on_clear_target_release(self) -> None:
        if not is_admin():
            QMessageBox.information(
                self, "Clear target release",
                "Changing local Windows Update policy requires administrator rights.")
            return
        from modules.updates.update_policy import set_target_release
        ok, msg = set_target_release("")
        if not ok:
            QMessageBox.warning(self, "Clear target release", msg)
        self._load_policy()

    def _refresh_task_health(self) -> None:
        """Re-read the scheduled task's actual last-run outcome from
        `schtasks` and reflect it in `_task_health_lbl`. Cheap enough
        (~tens of ms, measured) to run synchronously on the UI thread, same
        as every other schtasks call already in this class."""
        from modules.updates.task_health import check_task_health, task_copy_mismatch, latest_report
        health = check_task_health(UNATTENDED_TASK_NAME)
        self._task_copy_btn.hide()
        self._task_copy_lbl.setText(f"Task executable: {health.exe_path or 'unreadable / not registered'}")
        if task_copy_mismatch(health, sys.executable):
            set_role(self._task_copy_lbl, "statusWarning")
            self._task_copy_lbl.setText(f"Warning: task runs another copy: {health.exe_path}\n"
                                       f"This copy: {sys.executable}")
            self._task_copy_btn.show()
        report = latest_report(self.app.app_data_dir) if self.app else None
        self._latest_report_lbl.setText(
            f'<a href="{html.escape(QUrl.fromLocalFile(report).toString(), quote=True)}">Latest maintenance report</a>'
            if report else "Latest maintenance report: none yet")

        if health.exists is None:
            set_role(self._task_health_lbl, "statusWarning")
            self._task_health_lbl.setText(
                f"Task health: could not be checked — {health.error}"
            )
            return
        if not health.exists:
            set_role(self._task_health_lbl, "statusInfo")
            self._task_health_lbl.setText(
                "Task health: no scheduled task exists yet — click Create / Update Task."
            )
            return

        state_text = (
            "Enabled" if health.enabled else "Disabled" if health.enabled is False else "unknown state"
        )
        if health.last_run:
            run_text = f"last ran {health.last_run} — {health.last_result_text or 'unknown result'}"
        else:
            run_text = "has never run"
        next_text = f"next run {health.next_run}" if health.next_run else "no next run scheduled"
        self._task_health_lbl.setText(f"Task health: {state_text}; {run_text}; {next_text}.")

        failed_last_run = (
            health.last_run is not None
            and health.last_result_code not in (None, 0)
        )
        if failed_last_run:
            set_role(self._task_health_lbl, "statusError")
        elif health.enabled is False:
            set_role(self._task_health_lbl, "statusWarning")
        else:
            set_role(self._task_health_lbl, "statusSuccess")

    def _selected_unattended_stages(self) -> List[str]:
        stages = []
        if self._sched_wu.isChecked():
            stages.append("wu")
        if self._sched_winget.isChecked():
            stages.append("winget")
        if self._sched_store.isChecked():
            stages.append("store")
        if self._sched_cleanup.isChecked():
            stages.append("cleanup")
        if self._sched_dism.isChecked():
            stages.append("dism")
        return stages

    def _save_schedule(self) -> None:
        if self.app is None:
            return
        stages = self._selected_unattended_stages()
        if not stages:
            self._sched_status_lbl.setText("Select at least one stage.")
            return
        days = self._sched_days.value()
        time_str = self._sched_time.time().toString("HH:mm")

        self.app.config.set("updates.unattended_stages", stages)
        self.app.config.set("updates.unattended_interval_days", days)
        self.app.config.set("updates.unattended_time", time_str)
        # Flush now, before we create/run the task below — schtasks may invoke
        # --unattended (a separate process reading config.json from disk)
        # well before the 2s autosave debounce would otherwise fire.
        self.app.config.save()

        if getattr(sys, "frozen", False):
            exe_cmd = f'"{sys.executable}"'
        else:
            script = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "main.py"))
            exe_cmd = f'"{sys.executable}" "{script}"'
        task_cmd = [
            "schtasks", "/create", "/f",
            "/tn", UNATTENDED_TASK_NAME,
            "/tr", f'{exe_cmd} --unattended --stages {",".join(stages)}',
            "/sc", "DAILY", "/mo", str(days),
            "/st", time_str, "/rl", "HIGHEST",
        ]
        try:
            result = subprocess.run(
                task_cmd, capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            if result.returncode == 0:
                self._sched_status_lbl.setText(f"Task saved — every {days} day(s) at {time_str}.")
            else:
                self._sched_status_lbl.setText(f"Error: {result.stderr.strip()}")
        except Exception as e:
            self._sched_status_lbl.setText(f"Error: {e}")
        self._refresh_task_health()

    def _remove_schedule(self) -> None:
        try:
            result = subprocess.run(
                ["schtasks", "/delete", "/f", "/tn", UNATTENDED_TASK_NAME],
                capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            self._sched_status_lbl.setText(
                "Task removed." if result.returncode == 0 else f"Error: {result.stderr.strip()}"
            )
        except Exception as e:
            self._sched_status_lbl.setText(f"Error: {e}")
        self._refresh_task_health()

    def _run_schedule_now(self) -> None:
        try:
            result = subprocess.run(
                ["schtasks", "/run", "/tn", UNATTENDED_TASK_NAME],
                capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            self._sched_status_lbl.setText(
                "Task started." if result.returncode == 0 else f"Error: {result.stderr.strip()}"
            )
        except Exception as e:
            self._sched_status_lbl.setText(f"Error: {e}")

    def _save_legacy(self) -> None:
        time_str = self._legacy_time.time().toString("HH:mm")
        freq = self._legacy_freq.currentText().upper()
        script = (
            "winget upgrade --all --silent "
            "--accept-source-agreements --accept-package-agreements"
        )
        cmd = [
            "schtasks", "/create", "/f",
            "/tn", LEGACY_TASK_NAME,
            "/tr", f'"{cmd_exe()}" /c "{script}"',
            "/sc", freq,
            "/st", time_str,
        ]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            self._legacy_status_lbl.setText(
                "Schedule saved." if result.returncode == 0 else f"Error: {result.stderr.strip()}"
            )
        except Exception as e:
            self._legacy_status_lbl.setText(f"Error: {e}")

    def _remove_legacy(self) -> None:
        cmd = ["schtasks", "/delete", "/f", "/tn", LEGACY_TASK_NAME]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
                timeout=30,
            )
            self._legacy_status_lbl.setText(
                "Schedule removed." if result.returncode == 0 else f"Error: {result.stderr.strip()}"
            )
        except Exception as e:
            self._legacy_status_lbl.setText(f"Error: {e}")
