"""Shared Volume (Volum Comun) Module — simultaneous multi-output Windows volume control."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSlider,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.widget_life import widget_is_valid
from modules.shared_volume.audio_engine import (
    AudioOutput,
    list_audio_outputs,
    set_output_mute,
    set_output_volume,
    step_all_outputs,
    sync_all_outputs,
    toggle_mute_all,
)
from modules.shared_volume.hotkey_service import (
    SharedVolumeService,
    is_standalone_volum_comun_running,
    stop_standalone_volum_comun,
)
from ui.module_intro import module_intro

logger = logging.getLogger(__name__)

_INTRO_TEXT = (
    "Shared Volume (Volum Comun) intercepts your keyboard volume wheel and multimedia Volume Up / Volume Down keys "
    "to adjust all checked Windows audio outputs simultaneously by the same step (default ±2%). "
    "Pause anytime to restore standard single-device Windows volume, or uncheck fixed-volume headsets like Arctis Nova Pro."
)


def _config_path() -> Path:
    base = Path(os.environ.get("APPDATA") or str(Path.home())) / "WindowsTweaker"
    base.mkdir(parents=True, exist_ok=True)
    return base / "shared_volume.json"


def _load_settings() -> dict:
    defaults = {
        "auto_start": False,
        "step_pct": 2,
        "sync_mute": False,
        "excluded_ids": [],
    }
    try:
        p = _config_path()
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                defaults.update(data)
    except Exception:
        pass
    return defaults


def _save_settings(data: dict) -> None:
    try:
        _config_path().write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        logger.debug("Could not persist shared_volume.json", exc_info=True)


class SharedVolumeWidget(QWidget):
    """Interactive control panel for Shared Volume (Volum Comun) and live audio outputs."""

    _hotkey_adjusted = pyqtSignal(str, int, int)  # action, adjusted_count, failed_count
    _hotkey_error = pyqtSignal(str)

    def __init__(self, service: SharedVolumeService, settings: dict, parent=None) -> None:
        super().__init__(parent)
        self._service = service
        self._settings = settings
        self._outputs: list[AudioOutput] = []
        self._building_table = False

        self._hotkey_adjusted.connect(self._on_hotkey_adjusted)
        self._hotkey_error.connect(self._on_hotkey_error)

        root = QVBoxLayout(self)
        root.setContentsMargins(10, 8, 10, 8)
        root.setSpacing(8)

        root.addWidget(module_intro(_INTRO_TEXT))

        # Conflict banner if standalone VolumComun.exe is running
        self._conflict_banner = QFrame(self)
        self._conflict_banner.setObjectName("secNoticeBanner")
        cb_lay = QHBoxLayout(self._conflict_banner)
        cb_lay.setContentsMargins(10, 6, 10, 6)
        cb_lbl = QLabel(
            "Standalone VolumComun.exe is currently running and holds the Windows volume hotkeys. "
            "Stop it first to let WinClientTool manage Shared Volume directly."
        )
        cb_lbl.setWordWrap(True)
        cb_lay.addWidget(cb_lbl, 1)
        self._stop_ext_btn = QPushButton("Stop VolumComun.exe & Enable Here")
        self._stop_ext_btn.setObjectName("secPrimaryBtn")
        self._stop_ext_btn.setToolTip("Terminate standalone VolumComun.exe and immediately enable Shared Volume inside WinClientTool")
        self._stop_ext_btn.clicked.connect(self._on_stop_external_and_enable)
        cb_lay.addWidget(self._stop_ext_btn)
        self._conflict_banner.setVisible(False)
        root.addWidget(self._conflict_banner)

        # Row 1: Primary toggle, step size, mute sync, auto-start, refresh
        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)

        self._toggle_btn = QPushButton("▶ Enable Shared Volume")
        self._toggle_btn.setObjectName("secPrimaryBtn")
        self._toggle_btn.setToolTip("Enable or pause global keyboard volume wheel control across all included audio outputs")
        self._toggle_btn.clicked.connect(self._on_toggle_service)
        ctrl_row.addWidget(self._toggle_btn)

        self._status_pill = QLabel("Paused — standard Windows volume")
        self._status_pill.setObjectName("secSectionMeta")
        ctrl_row.addWidget(self._status_pill)

        ctrl_row.addSpacing(8)
        ctrl_row.addWidget(QLabel("Step (%):"))
        self._step_spin = QSpinBox()
        self._step_spin.setRange(1, 20)
        self._step_spin.setValue(int(self._settings.get("step_pct", 2)))
        self._step_spin.setSuffix("%")
        self._step_spin.setToolTip("Volume percentage added or subtracted per keyboard wheel detent (default: 2%)")
        self._step_spin.setAccessibleName("Volume Step Percentage")
        self._step_spin.valueChanged.connect(self._on_settings_changed)
        ctrl_row.addWidget(self._step_spin)

        self._mute_sync_chk = QCheckBox("Sync Mute Key")
        self._mute_sync_chk.setChecked(bool(self._settings.get("sync_mute", False)))
        self._mute_sync_chk.setToolTip("Also intercept the keyboard Mute key to mute/unmute all included outputs together")
        self._mute_sync_chk.toggled.connect(self._on_settings_changed)
        ctrl_row.addWidget(self._mute_sync_chk)

        self._auto_start_chk = QCheckBox("Auto-Enable on App Start")
        self._auto_start_chk.setChecked(bool(self._settings.get("auto_start", False)))
        self._auto_start_chk.setToolTip("Automatically activate Shared Volume whenever WinClientTool starts")
        self._auto_start_chk.toggled.connect(self._on_settings_changed)
        ctrl_row.addWidget(self._auto_start_chk)

        ctrl_row.addStretch(1)

        self._refresh_btn = QPushButton("Refresh Outputs")
        self._refresh_btn.setObjectName("compactBtn")
        self._refresh_btn.setToolTip("Re-scan connected Windows audio output devices and read their current volume levels")
        self._refresh_btn.clicked.connect(self.refresh_outputs)
        ctrl_row.addWidget(self._refresh_btn)
        root.addLayout(ctrl_row)

        # Row 2: Quick Master Controls
        master_row = QHBoxLayout()
        master_row.setSpacing(6)
        master_row.addWidget(QLabel("Quick Master:"))

        self._btn_down = QPushButton("- Step All")
        self._btn_down.setObjectName("compactBtn")
        self._btn_down.setToolTip("Decrease all included audio outputs by one step immediately")
        self._btn_down.clicked.connect(lambda: self._manual_step(-1))
        master_row.addWidget(self._btn_down)

        self._btn_up = QPushButton("+ Step All")
        self._btn_up.setObjectName("compactBtn")
        self._btn_up.setToolTip("Increase all included audio outputs by one step immediately")
        self._btn_up.clicked.connect(lambda: self._manual_step(1))
        master_row.addWidget(self._btn_up)

        self._btn_mute_all = QPushButton("Toggle Mute All")
        self._btn_mute_all.setObjectName("compactBtn")
        self._btn_mute_all.setToolTip("Mute all included audio outputs (or unmute all if every included output is muted)")
        self._btn_mute_all.clicked.connect(self._manual_toggle_mute)
        master_row.addWidget(self._btn_mute_all)

        master_row.addSpacing(12)
        master_row.addWidget(QLabel("Sync All To:"))
        self._sync_spin = QSpinBox()
        self._sync_spin.setRange(0, 100)
        self._sync_spin.setValue(30)
        self._sync_spin.setSuffix("%")
        self._sync_spin.setToolTip("Target volume percentage to set across all included outputs")
        self._sync_spin.setAccessibleName("Sync All Target Volume")
        master_row.addWidget(self._sync_spin)

        self._btn_sync = QPushButton("Apply Sync")
        self._btn_sync.setObjectName("compactBtn")
        self._btn_sync.setToolTip("Set every included audio output to the chosen target percentage")
        self._btn_sync.clicked.connect(self._manual_sync_all)
        master_row.addWidget(self._btn_sync)

        master_row.addStretch(1)
        root.addLayout(master_row)

        # Outputs Table
        self._table = QTableWidget(0, 5, self)
        self._table.setCornerButtonEnabled(False)
        self._table.setHorizontalHeaderLabels(["Include", "Audio Output Device", "Role", "Volume (0–100%)", "Mute"])
        for c, tip in enumerate((
            "Check to include this output in keyboard Shared Volume control; uncheck to leave it independent",
            "Active Windows audio playback endpoint",
            "Whether this device is the current Windows Default playback device",
            "Drag slider to adjust this specific output's volume immediately",
            "Toggle mute for this specific output device",
        )):
            hi = self._table.horizontalHeaderItem(c)
            if hi is not None:
                hi.setToolTip(tip)
        hh = self._table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
            hh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._table.setColumnWidth(3, 240)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self._table.setAlternatingRowColors(True)
        self._table.setAccessibleName("Connected Audio Outputs Table")
        self._table.setToolTip("Manage which connected Windows audio outputs are controlled together by Shared Volume")
        root.addWidget(self._table, 1)

        self._footer = QLabel("Ready.")
        self._footer.setObjectName("secSectionMeta")
        root.addWidget(self._footer)

        self._sync_service_ui()

    def attach_callbacks(self) -> None:
        """Re-bind service callbacks to this widget's Qt signals."""
        if self._service.is_running:
            self._service._on_adjusted = self._emit_adjusted
            self._service._on_error = self._emit_error
        self._sync_service_ui()

    def _emit_adjusted(self, action: str, adj: int, fail: int) -> None:
        if widget_is_valid(self):
            self._hotkey_adjusted.emit(action, adj, fail)

    def _emit_error(self, msg: str) -> None:
        if widget_is_valid(self):
            self._hotkey_error.emit(msg)

    def _sync_service_ui(self) -> None:
        active = self._service.is_running
        ext_running = is_standalone_volum_comun_running()
        self._conflict_banner.setVisible(ext_running and not active)
        if active:
            self._toggle_btn.setText("⏸ Pause Shared Volume")
            self._status_pill.setText(f"Active — keyboard wheel adjusts all included outputs (±{self._step_spin.value()}%)")
        else:
            self._toggle_btn.setText("▶ Enable Shared Volume")
            self._status_pill.setText("Paused — standard Windows single-device volume")

    def _excluded_set(self) -> set[str]:
        return set(self._settings.get("excluded_ids", []))

    def _on_settings_changed(self) -> None:
        self._settings["step_pct"] = self._step_spin.value()
        self._settings["sync_mute"] = self._mute_sync_chk.isChecked()
        self._settings["auto_start"] = self._auto_start_chk.isChecked()
        _save_settings(self._settings)
        self._service.update_settings(
            step_pct=self._settings["step_pct"],
            sync_mute=self._settings["sync_mute"],
            excluded_ids=self._excluded_set(),
        )
        self._sync_service_ui()

    def _on_toggle_service(self) -> None:
        if self._service.is_running:
            self._service.stop()
            self._footer.setText("Shared Volume paused — media keys restored to standard Windows behavior.")
            self._sync_service_ui()
            return
        ok, msg = self._service.start(
            step_pct=self._step_spin.value(),
            sync_mute=self._mute_sync_chk.isChecked(),
            excluded_ids=self._excluded_set(),
            on_adjusted=self._emit_adjusted,
            on_error=self._emit_error,
        )
        self._footer.setText(msg)
        self._sync_service_ui()

    def _on_stop_external_and_enable(self) -> None:
        stop_standalone_volum_comun()
        ok, msg = self._service.start(
            step_pct=self._step_spin.value(),
            sync_mute=self._mute_sync_chk.isChecked(),
            excluded_ids=self._excluded_set(),
            on_adjusted=self._emit_adjusted,
            on_error=self._emit_error,
        )
        self._footer.setText("Stopped standalone VolumComun.exe — " + msg if ok else msg)
        self._sync_service_ui()

    def refresh_outputs(self) -> None:
        try:
            self._outputs = list_audio_outputs()
        except Exception as exc:
            self._footer.setText(f"Could not enumerate audio outputs: {exc}")
            return
        self._render_table()
        self._sync_service_ui()
        self._footer.setText(f"Detected {len(self._outputs)} active Windows audio output(s).")

    def _render_table(self) -> None:
        self._building_table = True
        excluded = self._excluded_set()
        self._table.setRowCount(len(self._outputs))
        for r, out in enumerate(self._outputs):
            self._table.setRowHeight(r, 34)

            # Col 0: Include checkbox
            chk_wrap = QWidget()
            cl = QHBoxLayout(chk_wrap)
            cl.setContentsMargins(6, 0, 6, 0)
            cl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            chk = QCheckBox()
            chk.setChecked(out.device_id not in excluded)
            chk.setToolTip(f"Include '{out.name}' in Shared Volume keyboard control")
            chk.toggled.connect(lambda checked, did=out.device_id: self._on_include_toggled(did, checked))
            cl.addWidget(chk)
            self._table.setCellWidget(r, 0, chk_wrap)

            # Col 1: Device Name
            self._table.setItem(r, 1, QTableWidgetItem(out.name))

            # Col 2: Role
            self._table.setItem(r, 2, QTableWidgetItem("Default" if out.is_default else "Connected"))

            # Col 3: Volume slider + % label
            vol_wrap = QWidget()
            vl = QHBoxLayout(vol_wrap)
            vl.setContentsMargins(6, 2, 6, 2)
            vl.setSpacing(6)
            slider = QSlider(Qt.Orientation.Horizontal)
            slider.setRange(0, 100)
            slider.setValue(out.volume_pct)
            slider.setToolTip(f"Adjust volume for '{out.name}' ({out.volume_pct}%)")
            pct_lbl = QLabel(f"{out.volume_pct:3d}%")
            pct_lbl.setMinimumWidth(38)

            def _on_slide(val: int, did=out.device_id, lbl=pct_lbl) -> None:
                lbl.setText(f"{val:3d}%")
                if not self._building_table:
                    try:
                        set_output_volume(did, val / 100.0)
                    except Exception:
                        pass

            slider.valueChanged.connect(_on_slide)
            vl.addWidget(slider, 1)
            vl.addWidget(pct_lbl)
            self._table.setCellWidget(r, 3, vol_wrap)

            # Col 4: Mute toggle button
            m_btn = QPushButton("Unmute" if out.muted else "Mute")
            m_btn.setObjectName("compactBtn")
            m_btn.setToolTip(f"{'Unmute' if out.muted else 'Mute'} '{out.name}'")
            m_btn.clicked.connect(lambda _c=False, did=out.device_id, cur=out.muted: self._on_toggle_device_mute(did, not cur))
            self._table.setCellWidget(r, 4, m_btn)

        self._building_table = False

    def _on_include_toggled(self, device_id: str, included: bool) -> None:
        if self._building_table:
            return
        excl = self._excluded_set()
        if included:
            excl.discard(device_id)
        else:
            excl.add(device_id)
        self._settings["excluded_ids"] = sorted(excl)
        _save_settings(self._settings)
        self._service.update_settings(
            step_pct=self._step_spin.value(),
            sync_mute=self._mute_sync_chk.isChecked(),
            excluded_ids=excl,
        )

    def _on_toggle_device_mute(self, device_id: str, muted: bool) -> None:
        try:
            set_output_mute(device_id, muted)
            self.refresh_outputs()
        except Exception as exc:
            self._footer.setText(f"Mute toggle failed: {exc}")

    def _manual_step(self, direction: int) -> None:
        delta = direction * (self._step_spin.value() / 100.0)
        try:
            adj, fail = step_all_outputs(delta, self._excluded_set())
            self.refresh_outputs()
            self._footer.setText(f"Adjusted {adj} output(s) by {direction * self._step_spin.value():+d}% ({fail} failed).")
        except Exception as exc:
            self._footer.setText(f"Step failed: {exc}")

    def _manual_toggle_mute(self) -> None:
        try:
            muted, adj, fail = toggle_mute_all(self._excluded_set())
            self.refresh_outputs()
            self._footer.setText(f"{'Muted' if muted else 'Unmuted'} {adj} included output(s) ({fail} failed).")
        except Exception as exc:
            self._footer.setText(f"Mute All failed: {exc}")

    def _manual_sync_all(self) -> None:
        pct = self._sync_spin.value()
        try:
            adj, fail = sync_all_outputs(pct / 100.0, self._excluded_set())
            self.refresh_outputs()
            self._footer.setText(f"Synced {adj} included output(s) to {pct}% ({fail} failed).")
        except Exception as exc:
            self._footer.setText(f"Sync failed: {exc}")

    def _on_hotkey_adjusted(self, action: str, adj: int, fail: int) -> None:
        if not widget_is_valid(self):
            return
        self.refresh_outputs()
        label = {"up": "Volume Up", "down": "Volume Down", "mute": "Muted All", "unmute": "Unmuted All"}.get(action, action)
        warn = f" ({fail} output(s) could not be adjusted)" if fail else ""
        self._footer.setText(f"Keyboard {label} applied to {adj} output(s){warn}.")

    def _on_hotkey_error(self, msg: str) -> None:
        if widget_is_valid(self):
            self._footer.setText(f"Audio service error: {msg}")


class SharedVolumeModule(BaseModule):
    """Volum Comun / Shared Volume tab hosted inside Hardware & Tuning."""

    name = "Shared Volume"
    icon = "🔊"
    description = "Adjust all connected Windows audio outputs simultaneously with your keyboard volume wheel"
    group = ModuleGroup.SYSTEM
    requires_admin = False

    def __init__(self) -> None:
        super().__init__()
        self._app = None
        self._service = SharedVolumeService()
        self._settings: dict = {}
        self._widget: Optional[SharedVolumeWidget] = None
        self._loaded = False

    def on_start(self, app) -> None:
        self._app = app
        self._settings = _load_settings()
        if self._settings.get("auto_start", False) and not is_standalone_volum_comun_running():
            ok, msg = self._service.start(
                step_pct=int(self._settings.get("step_pct", 2)),
                sync_mute=bool(self._settings.get("sync_mute", False)),
                excluded_ids=self._settings.get("excluded_ids", []),
            )
            if not ok:
                logger.warning("SharedVolume auto-start skipped: %s", msg)

    def create_widget(self) -> QWidget:
        if not self._settings:
            self._settings = _load_settings()
        self._widget = SharedVolumeWidget(self._service, self._settings)
        return self._widget

    def on_activate(self) -> None:
        if self._widget is None or not widget_is_valid(self._widget):
            return
        self._widget.attach_callbacks()
        self._widget.refresh_outputs()
        self._loaded = True

    def on_deactivate(self) -> None:
        # Keep the background hotkey listener running when switching tabs!
        pass

    def on_stop(self) -> None:
        self._service.stop()
        self.cancel_all_workers()
