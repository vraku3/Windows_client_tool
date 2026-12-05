"""Shared Volume (Volum Comun) Module — simultaneous multi-output Windows volume control."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMenu,
    QPushButton,
    QSlider,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.widget_life import widget_is_valid
from modules.shared_volume.audio_engine import (
    AudioOutput,
    apply_audio_profile,
    list_audio_outputs,
    set_default_audio_output,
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
from modules.shared_volume.osd_overlay import VolumeOsdOverlay
from ui.module_intro import module_intro

logger = logging.getLogger(__name__)

_INTRO_TEXT = (
    "Shared Volume (Volum Comun) intercepts your keyboard volume wheel and multimedia Volume Up / Volume Down keys "
    "to adjust all checked Windows audio outputs simultaneously by the same step (default ±2%). "
    "Customize per-device Step Ratio, Max Volume Cap %, 1-click Audio Profiles, floating Volume OSD, and Default Output switching."
)

_RATIO_CHOICES: tuple[tuple[str, float], ...] = (
    ("0.5×", 0.5),
    ("1.0×", 1.0),
    ("1.5×", 1.5),
    ("2.0×", 2.0),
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
        "show_osd": True,
        "excluded_ids": [],
        "multipliers": {},
        "max_caps": {},
        "profiles": {},
    }
    try:
        p = _config_path()
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                defaults.update(data)
    except Exception:
        logger.warning("_load_settings: _config_path() failed", exc_info=True)
    return defaults


def _save_settings(data: dict) -> None:
    try:
        _config_path().write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        logger.debug("Could not persist shared_volume.json", exc_info=True)


class _HotkeyBridge(QObject):
    """Thread-safe Qt signal bridge so background hotkeys trigger OSD & UI updates safely."""

    adjusted = pyqtSignal(str, int, int)
    error = pyqtSignal(str)


class SharedVolumeWidget(QWidget):
    """Interactive control panel for Shared Volume (Volum Comun) and live audio outputs."""

    def __init__(
        self,
        service: SharedVolumeService,
        settings: dict,
        bridge: _HotkeyBridge,
        osd: VolumeOsdOverlay,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._service = service
        self._settings = settings
        self._bridge = bridge
        self._osd = osd
        self._outputs: list[AudioOutput] = []
        self._last_device_sig: tuple[str, ...] = ()
        self._building_table = False

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(3000)
        self._poll_timer.timeout.connect(self._poll_usb_changes)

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

        # Row 1: Primary toggle, step size, mute sync, OSD, auto-start, refresh
        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)

        self._toggle_btn = QPushButton("▶ Enable Shared Volume")
        self._toggle_btn.setObjectName("secPrimaryBtn")
        self._toggle_btn.setToolTip("Enable or pause global keyboard volume wheel control across all included audio outputs")
        self._toggle_btn.clicked.connect(self.toggle_service)
        ctrl_row.addWidget(self._toggle_btn)

        self._status_pill = QLabel("Paused — standard Windows volume")
        self._status_pill.setObjectName("secSectionMeta")
        ctrl_row.addWidget(self._status_pill)

        ctrl_row.addSpacing(6)
        ctrl_row.addWidget(QLabel("Step:"))
        self._step_spin = QSpinBox()
        self._step_spin.setRange(1, 20)
        self._step_spin.setValue(int(self._settings.get("step_pct", 2)))
        self._step_spin.setSuffix("%")
        self._step_spin.setToolTip("Base volume percentage added or subtracted per keyboard wheel detent (default: 2%)")
        self._step_spin.setAccessibleName("Volume Step Percentage")
        self._step_spin.valueChanged.connect(self._on_settings_changed)
        ctrl_row.addWidget(self._step_spin)

        self._mute_sync_chk = QCheckBox("Sync Mute")
        self._mute_sync_chk.setChecked(bool(self._settings.get("sync_mute", False)))
        self._mute_sync_chk.setToolTip("Also intercept the keyboard Mute key to mute/unmute all included outputs together")
        self._mute_sync_chk.toggled.connect(self._on_settings_changed)
        ctrl_row.addWidget(self._mute_sync_chk)

        self._osd_chk = QCheckBox("Show OSD")
        self._osd_chk.setChecked(bool(self._settings.get("show_osd", True)))
        self._osd_chk.setToolTip("Show a discreet click-through volume overlay in the top-right corner when turning the keyboard wheel")
        self._osd_chk.toggled.connect(self._on_settings_changed)
        ctrl_row.addWidget(self._osd_chk)

        self._auto_start_chk = QCheckBox("Auto-Enable")
        self._auto_start_chk.setChecked(bool(self._settings.get("auto_start", False)))
        self._auto_start_chk.setToolTip("Automatically activate Shared Volume whenever WinClientTool starts")
        self._auto_start_chk.toggled.connect(self._on_settings_changed)
        ctrl_row.addWidget(self._auto_start_chk)

        ctrl_row.addStretch(1)

        self._refresh_btn = QPushButton("Refresh")
        self._refresh_btn.setObjectName("compactBtn")
        self._refresh_btn.setToolTip("Re-scan connected Windows audio output devices and read their current volume levels")
        self._refresh_btn.clicked.connect(self.refresh_outputs)
        ctrl_row.addWidget(self._refresh_btn)
        root.addLayout(ctrl_row)

        # Row 2: Quick Master Controls + 1-Click Audio Profiles + Fixed-100% Helper
        master_row = QHBoxLayout()
        master_row.setSpacing(6)
        master_row.addWidget(QLabel("Master:"))

        self._btn_down = QPushButton("- Step")
        self._btn_down.setObjectName("compactBtn")
        self._btn_down.setToolTip("Decrease all included audio outputs by one step immediately")
        self._btn_down.clicked.connect(lambda: self.manual_step(-1))
        master_row.addWidget(self._btn_down)

        self._btn_up = QPushButton("+ Step")
        self._btn_up.setObjectName("compactBtn")
        self._btn_up.setToolTip("Increase all included audio outputs by one step immediately")
        self._btn_up.clicked.connect(lambda: self.manual_step(1))
        master_row.addWidget(self._btn_up)

        self._btn_mute_all = QPushButton("Mute All")
        self._btn_mute_all.setObjectName("compactBtn")
        self._btn_mute_all.setToolTip("Mute all included audio outputs (or unmute all if every included output is muted)")
        self._btn_mute_all.clicked.connect(self.manual_toggle_mute)
        master_row.addWidget(self._btn_mute_all)

        master_row.addSpacing(8)
        self._sync_spin = QSpinBox()
        self._sync_spin.setRange(0, 100)
        self._sync_spin.setValue(30)
        self._sync_spin.setSuffix("%")
        self._sync_spin.setToolTip("Target volume percentage to set across all included outputs")
        self._sync_spin.setAccessibleName("Sync All Target Volume")
        master_row.addWidget(self._sync_spin)

        self._btn_sync = QPushButton("Sync All")
        self._btn_sync.setObjectName("compactBtn")
        self._btn_sync.setToolTip("Set every included audio output to the chosen target percentage")
        self._btn_sync.clicked.connect(self._manual_sync_all)
        master_row.addWidget(self._btn_sync)

        master_row.addSpacing(10)
        self._save_prof_btn = QPushButton("Save Profile...")
        self._save_prof_btn.setObjectName("compactBtn")
        self._save_prof_btn.setToolTip("Save current volumes, mute states, and device selections as a named 1-click audio profile")
        self._save_prof_btn.clicked.connect(self._on_save_profile)
        master_row.addWidget(self._save_prof_btn)

        self._profiles_btn = QToolButton()
        self._profiles_btn.setText("Profiles ▾")
        self._profiles_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._profiles_btn.setToolTip("Apply or delete saved 1-click audio profiles (e.g. Desk, Night, Gaming)")
        self._profiles_menu = QMenu(self._profiles_btn)
        self._profiles_btn.setMenu(self._profiles_menu)
        self._rebuild_profiles_menu()
        master_row.addWidget(self._profiles_btn)

        self._excl_fixed_btn = QPushButton("Exclude Fixed 100%")
        self._excl_fixed_btn.setObjectName("compactBtn")
        self._excl_fixed_btn.setToolTip("Uncheck devices reporting a fixed 100% level (such as Arctis Nova Pro Wireless USB station)")
        self._excl_fixed_btn.clicked.connect(self._exclude_fixed_100_devices)
        master_row.addWidget(self._excl_fixed_btn)

        master_row.addStretch(1)
        root.addLayout(master_row)

        # Outputs Table (7 columns: Include, Device, Role / Default, Volume, Ratio, Max Cap, Mute)
        self._table = QTableWidget(0, 7, self)
        self._table.setCornerButtonEnabled(False)
        self._table.setHorizontalHeaderLabels(
            ["Include", "Audio Output Device", "Default", "Volume (0–100%)", "Ratio", "Max Cap", "Mute"]
        )
        for c, tip in enumerate((
            "Check to include this output in keyboard Shared Volume control; uncheck to leave it independent",
            "Active Windows audio playback endpoint (auto-refreshes every 3s when USB devices connect/disconnect)",
            "Current Windows Default output — click Set Default to switch immediately",
            "Drag slider to adjust this specific output's volume immediately",
            "Step multiplier for this output (e.g. 1.5x moves faster on quieter outputs)",
            "Maximum volume ceiling (%) that Shared Volume will never exceed on this output",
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
            hh.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        self._table.setColumnWidth(3, 210)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self._table.setAlternatingRowColors(True)
        self._table.setAccessibleName("Connected Audio Outputs Table")
        self._table.setToolTip("Manage included outputs, per-device step ratio, max cap, default output, and live volume sliders")
        root.addWidget(self._table, 1)

        self._footer = QLabel("Ready.")
        self._footer.setObjectName("secSectionMeta")
        root.addWidget(self._footer)

        self._sync_service_ui()

    def start_polling(self) -> None:
        self._poll_timer.start()

    def stop_polling(self) -> None:
        self._poll_timer.stop()

    def _poll_usb_changes(self) -> None:
        try:
            outs = list_audio_outputs()
        except Exception:
            logger.warning("_poll_usb_changes: falling back after an error", exc_info=True)
            return
        sig = tuple(f"{o.device_id}:{o.is_default}" for o in outs)
        if sig != self._last_device_sig:
            self._outputs = outs
            self._last_device_sig = sig
            self._render_table()
            self._footer.setText(f"Audio devices updated — {len(outs)} active output(s).")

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

    def _multipliers(self) -> dict[str, float]:
        return dict(self._settings.get("multipliers", {}))

    def _max_caps(self) -> dict[str, int]:
        return dict(self._settings.get("max_caps", {}))

    def _push_settings_to_service(self) -> None:
        self._service.update_settings(
            step_pct=int(self._settings.get("step_pct", 2)),
            sync_mute=bool(self._settings.get("sync_mute", False)),
            excluded_ids=self._excluded_set(),
            multipliers=self._multipliers(),
            max_caps=self._max_caps(),
        )

    def _on_settings_changed(self) -> None:
        self._settings["step_pct"] = self._step_spin.value()
        self._settings["sync_mute"] = self._mute_sync_chk.isChecked()
        self._settings["show_osd"] = self._osd_chk.isChecked()
        self._settings["auto_start"] = self._auto_start_chk.isChecked()
        _save_settings(self._settings)
        self._push_settings_to_service()
        self._sync_service_ui()

    def toggle_service(self) -> None:
        if self._service.is_running:
            self._service.stop()
            self._footer.setText("Shared Volume paused — media keys restored to standard Windows behavior.")
            self._sync_service_ui()
            return
        ok, msg = self._service.start(
            step_pct=self._step_spin.value(),
            sync_mute=self._mute_sync_chk.isChecked(),
            excluded_ids=self._excluded_set(),
            multipliers=self._multipliers(),
            max_caps=self._max_caps(),
            on_adjusted=lambda a, adj, fail: self._bridge.adjusted.emit(a, adj, fail),
            on_error=lambda e: self._bridge.error.emit(e),
        )
        self._footer.setText(msg)
        self._sync_service_ui()

    def _on_stop_external_and_enable(self) -> None:
        stop_standalone_volum_comun()
        ok, msg = self._service.start(
            step_pct=self._step_spin.value(),
            sync_mute=self._mute_sync_chk.isChecked(),
            excluded_ids=self._excluded_set(),
            multipliers=self._multipliers(),
            max_caps=self._max_caps(),
            on_adjusted=lambda a, adj, fail: self._bridge.adjusted.emit(a, adj, fail),
            on_error=lambda e: self._bridge.error.emit(e),
        )
        self._footer.setText("Stopped standalone VolumComun.exe — " + msg if ok else msg)
        self._sync_service_ui()

    def refresh_outputs(self) -> None:
        try:
            self._outputs = list_audio_outputs()
            self._last_device_sig = tuple(f"{o.device_id}:{o.is_default}" for o in self._outputs)
        except Exception as exc:
            self._footer.setText(f"Could not enumerate audio outputs: {exc}")
            return
        self._render_table()
        self._sync_service_ui()
        self._footer.setText(f"Detected {len(self._outputs)} active Windows audio output(s).")

    def _render_table(self) -> None:
        self._building_table = True
        excluded = self._excluded_set()
        mults = self._multipliers()
        caps = self._max_caps()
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

            # Col 2: Default indicator or Set Default button
            if out.is_default:
                self._table.setCellWidget(r, 2, None)
                self._table.setItem(r, 2, QTableWidgetItem("★ Default"))
            else:
                self._table.setItem(r, 2, QTableWidgetItem(""))
                def_btn = QPushButton("Set Default")
                def_btn.setObjectName("compactBtn")
                def_btn.setToolTip(f"Set '{out.name}' as the Windows Default playback device")
                def_btn.clicked.connect(lambda _c=False, did=out.device_id, nm=out.name: self._on_set_default(did, nm))
                self._table.setCellWidget(r, 2, def_btn)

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
                        logger.warning("_on_slide: set_output_volume() failed", exc_info=True)

            slider.valueChanged.connect(_on_slide)
            vl.addWidget(slider, 1)
            vl.addWidget(pct_lbl)
            self._table.setCellWidget(r, 3, vol_wrap)

            # Col 4: Step Ratio selector
            ratio_combo = QComboBox()
            cur_mult = float(mults.get(out.device_id, 1.0))
            sel_idx = 1
            for idx_c, (rlbl, rval) in enumerate(_RATIO_CHOICES):
                ratio_combo.addItem(rlbl, rval)
                if abs(rval - cur_mult) < 0.05:
                    sel_idx = idx_c
            ratio_combo.setCurrentIndex(sel_idx)
            ratio_combo.setToolTip(f"Step multiplier for '{out.name}' (scales the base keyboard step)")
            ratio_combo.setAccessibleName(f"Step Ratio for {out.name}")
            ratio_combo.currentIndexChanged.connect(
                lambda _i, did=out.device_id, cb=ratio_combo: self._on_ratio_changed(did, float(cb.currentData()))
            )
            self._table.setCellWidget(r, 4, ratio_combo)

            # Col 5: Max Cap % spinbox
            cap_spin = QSpinBox()
            cap_spin.setRange(10, 100)
            cap_spin.setSingleStep(5)
            cap_spin.setSuffix("%")
            cap_spin.setValue(int(caps.get(out.device_id, 100)))
            cap_spin.setToolTip(f"Maximum volume ceiling (%) for '{out.name}' when using Shared Volume")
            cap_spin.setAccessibleName(f"Max Volume Cap for {out.name}")
            cap_spin.valueChanged.connect(lambda val, did=out.device_id: self._on_cap_changed(did, val))
            self._table.setCellWidget(r, 5, cap_spin)

            # Col 6: Mute toggle button
            m_btn = QPushButton("Unmute" if out.muted else "Mute")
            m_btn.setObjectName("compactBtn")
            m_btn.setToolTip(f"{'Unmute' if out.muted else 'Mute'} '{out.name}'")
            m_btn.clicked.connect(lambda _c=False, did=out.device_id, cur=out.muted: self._on_toggle_device_mute(did, not cur))
            self._table.setCellWidget(r, 6, m_btn)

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
        self._push_settings_to_service()

    def _on_ratio_changed(self, device_id: str, ratio: float) -> None:
        if self._building_table:
            return
        mults = self._multipliers()
        mults[device_id] = ratio
        self._settings["multipliers"] = mults
        _save_settings(self._settings)
        self._push_settings_to_service()

    def _on_cap_changed(self, device_id: str, cap_pct: int) -> None:
        if self._building_table:
            return
        caps = self._max_caps()
        caps[device_id] = int(cap_pct)
        self._settings["max_caps"] = caps
        _save_settings(self._settings)
        self._push_settings_to_service()

    def _on_set_default(self, device_id: str, name: str) -> None:
        if set_default_audio_output(device_id):
            self.refresh_outputs()
            self._footer.setText(f"Switched Windows Default output to '{name}'.")
        else:
            self._footer.setText(f"Could not switch default output to '{name}'.")

    def _exclude_fixed_100_devices(self) -> None:
        excl = self._excluded_set()
        added: list[str] = []
        for out in self._outputs:
            if out.volume_pct == 100 and ("arctis" in out.name.lower() or "wireless" in out.name.lower() or out.device_id not in excl):
                if out.volume_pct == 100 and not out.is_default:
                    excl.add(out.device_id)
                    added.append(out.name)
        if added:
            self._settings["excluded_ids"] = sorted(excl)
            _save_settings(self._settings)
            self._push_settings_to_service()
            self._render_table()
            self._footer.setText(f"Excluded fixed-100% output(s): {', '.join(added)}.")
        else:
            self._footer.setText("No non-default outputs at 100% found to exclude.")

    def _on_save_profile(self) -> None:
        name, ok = QInputDialog.getText(self, "Save Audio Profile", "Profile name (e.g. Desk, Night, Gaming):")
        if not ok or not name.strip():
            return
        outs = list_audio_outputs()
        prof = {
            "excluded_ids": sorted(self._excluded_set()),
            "volumes": {o.device_id: o.volume_pct for o in outs},
            "mutes": {o.device_id: o.muted for o in outs},
            "multipliers": self._multipliers(),
            "max_caps": self._max_caps(),
        }
        profiles = dict(self._settings.get("profiles", {}))
        profiles[name.strip()] = prof
        self._settings["profiles"] = profiles
        _save_settings(self._settings)
        self._rebuild_profiles_menu()
        self._footer.setText(f"Saved audio profile '{name.strip()}'.")

    def _apply_profile(self, name: str) -> None:
        profiles = self._settings.get("profiles", {})
        prof = profiles.get(name)
        if not isinstance(prof, dict):
            return
        self._settings["excluded_ids"] = list(prof.get("excluded_ids", []))
        self._settings["multipliers"] = dict(prof.get("multipliers", {}))
        self._settings["max_caps"] = dict(prof.get("max_caps", {}))
        _save_settings(self._settings)
        self._push_settings_to_service()
        applied, fail = apply_audio_profile(prof.get("volumes", {}), prof.get("mutes", {}))
        self.refresh_outputs()
        self._footer.setText(f"Applied profile '{name}' to {applied} output(s) ({fail} failed).")

    def _delete_profile(self, name: str) -> None:
        profiles = dict(self._settings.get("profiles", {}))
        if name in profiles:
            del profiles[name]
            self._settings["profiles"] = profiles
            _save_settings(self._settings)
            self._rebuild_profiles_menu()
            self._footer.setText(f"Deleted audio profile '{name}'.")

    def _rebuild_profiles_menu(self) -> None:
        self._profiles_menu.clear()
        profiles = self._settings.get("profiles", {})
        if not profiles:
            act = self._profiles_menu.addAction("(No saved profiles yet)")
            act.setEnabled(False)
            act.setToolTip("Click Save Profile... to save your current volumes and device selections")
            return
        for pname in sorted(profiles.keys()):
            act = self._profiles_menu.addAction(f"Apply: {pname}")
            act.setToolTip(f"Restore volumes, mute states, and include flags from '{pname}'")
            act.triggered.connect(lambda _c=False, n=pname: self._apply_profile(n))
        self._profiles_menu.addSeparator()
        del_m = self._profiles_menu.addMenu("Delete Profile")
        for pname in sorted(profiles.keys()):
            dact = del_m.addAction(f"Delete '{pname}'")
            dact.setToolTip(f"Remove saved profile '{pname}'")
            dact.triggered.connect(lambda _c=False, n=pname: self._delete_profile(n))

    def _on_toggle_device_mute(self, device_id: str, muted: bool) -> None:
        try:
            set_output_mute(device_id, muted)
            self.refresh_outputs()
        except Exception as exc:
            self._footer.setText(f"Mute toggle failed: {exc}")

    def manual_step(self, direction: int) -> None:
        delta = direction * (self._step_spin.value() / 100.0)
        try:
            adj, fail = step_all_outputs(
                delta,
                excluded_ids=self._excluded_set(),
                multipliers=self._multipliers(),
                max_caps=self._max_caps(),
            )
            self.refresh_outputs()
            self._footer.setText(f"Adjusted {adj} output(s) by {direction * self._step_spin.value():+d}% ({fail} failed).")
        except Exception as exc:
            self._footer.setText(f"Step failed: {exc}")

    def manual_toggle_mute(self) -> None:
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

    def notify_hotkey_adjusted(self, action: str, adj: int, fail: int) -> None:
        if not widget_is_valid(self):
            return
        self.refresh_outputs()
        label = {"up": "Volume Up", "down": "Volume Down", "mute": "Muted All", "unmute": "Unmuted All"}.get(action, action)
        warn = f" ({fail} output(s) could not be adjusted)" if fail else ""
        self._footer.setText(f"Keyboard {label} applied to {adj} output(s){warn}.")

    def notify_hotkey_error(self, msg: str) -> None:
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
        self._bridge: Optional[_HotkeyBridge] = None
        self._osd: Optional[VolumeOsdOverlay] = None
        self._widget: Optional[SharedVolumeWidget] = None

    def _ensure_qt_helpers(self) -> None:
        if self._bridge is None:
            self._bridge = _HotkeyBridge()
            self._bridge.adjusted.connect(self._on_bridge_adjusted)
            self._bridge.error.connect(self._on_bridge_error)
        if self._osd is None:
            theme = "dark"
            if self._app is not None and getattr(self._app, "config", None) is not None:
                theme = self._app.config.get("app.theme", "dark") or "dark"
            self._osd = VolumeOsdOverlay(theme=theme)

    def on_start(self, app) -> None:
        self._app = app
        self._settings = _load_settings()
        if app is not None:
            eb = getattr(app, "event_bus", None)
            if eb is not None:
                eb.subscribe("shared_volume.tray_cmd", self._on_tray_command)
            tm = getattr(app, "theme", None)
            if tm is not None and hasattr(tm, "theme_changed"):
                tm.theme_changed.connect(self._on_theme_changed)

        if self._settings.get("auto_start", False) and not is_standalone_volum_comun_running():
            ok, msg = self._service.start(
                step_pct=int(self._settings.get("step_pct", 2)),
                sync_mute=bool(self._settings.get("sync_mute", False)),
                excluded_ids=self._settings.get("excluded_ids", []),
                multipliers=self._settings.get("multipliers", {}),
                max_caps=self._settings.get("max_caps", {}),
                on_adjusted=self._raw_hotkey_adjusted,
                on_error=self._raw_hotkey_error,
            )
            if not ok:
                logger.warning("SharedVolume auto-start skipped: %s", msg)

    def _raw_hotkey_adjusted(self, action: str, adj: int, fail: int) -> None:
        if self._bridge is not None and widget_is_valid(self._bridge):
            self._bridge.adjusted.emit(action, adj, fail)

    def _raw_hotkey_error(self, msg: str) -> None:
        if self._bridge is not None and widget_is_valid(self._bridge):
            self._bridge.error.emit(msg)

    def _on_bridge_adjusted(self, action: str, adj: int, fail: int) -> None:
        if self._settings.get("show_osd", True) and self._osd is not None and widget_is_valid(self._osd):
            try:
                excl = set(self._settings.get("excluded_ids", []))
                outs = [o for o in list_audio_outputs() if o.device_id not in excl]
                hdr = {
                    "up": f"🔊 Shared Volume (+{self._settings.get('step_pct', 2)}%)",
                    "down": f"🔉 Shared Volume (-{self._settings.get('step_pct', 2)}%)",
                    "mute": "🔇 Shared Volume (Muted)",
                    "unmute": "🔊 Shared Volume (Unmuted)",
                }.get(action, "🔊 Shared Volume")
                self._osd.show_levels(outs, header=hdr)
            except Exception:
                logger.warning("_on_bridge_adjusted: set() failed", exc_info=True)
        if self._widget is not None and widget_is_valid(self._widget):
            self._widget.notify_hotkey_adjusted(action, adj, fail)

    def _on_bridge_error(self, msg: str) -> None:
        if self._widget is not None and widget_is_valid(self._widget):
            self._widget.notify_hotkey_error(msg)

    def _on_tray_command(self, data: dict) -> None:
        cmd = (data or {}).get("command", "")
        if cmd == "toggle":
            if self._widget is not None and widget_is_valid(self._widget):
                self._widget.toggle_service()
            elif self._service.is_running:
                self._service.stop()
            else:
                self._ensure_qt_helpers()
                self._service.start(
                    step_pct=int(self._settings.get("step_pct", 2)),
                    sync_mute=bool(self._settings.get("sync_mute", False)),
                    excluded_ids=self._settings.get("excluded_ids", []),
                    multipliers=self._settings.get("multipliers", {}),
                    max_caps=self._settings.get("max_caps", {}),
                    on_adjusted=self._raw_hotkey_adjusted,
                    on_error=self._raw_hotkey_error,
                )
        elif cmd in ("up", "down"):
            direction = 1 if cmd == "up" else -1
            step = direction * (int(self._settings.get("step_pct", 2)) / 100.0)
            adj, fail = step_all_outputs(
                step,
                excluded_ids=self._settings.get("excluded_ids", []),
                multipliers=self._settings.get("multipliers", {}),
                max_caps=self._settings.get("max_caps", {}),
            )
            self._on_bridge_adjusted(cmd, adj, fail)
        elif cmd == "mute":
            muted, adj, fail = toggle_mute_all(self._settings.get("excluded_ids", []))
            self._on_bridge_adjusted("mute" if muted else "unmute", adj, fail)

    def _on_theme_changed(self, new_theme: str) -> None:
        if self._osd is not None and widget_is_valid(self._osd):
            self._osd.set_theme(new_theme)

    def create_widget(self) -> QWidget:
        if not self._settings:
            self._settings = _load_settings()
        self._ensure_qt_helpers()
        assert self._bridge is not None and self._osd is not None
        self._widget = SharedVolumeWidget(self._service, self._settings, self._bridge, self._osd)
        from ui.help import pane_help
        pane_help.apply(self._widget)  # Qt's table corner button
        return self._widget

    def on_activate(self) -> None:
        if self._widget is None or not widget_is_valid(self._widget):
            return
        self._widget.refresh_outputs()
        self._widget.start_polling()

    def on_deactivate(self) -> None:
        if self._widget is not None and widget_is_valid(self._widget):
            self._widget.stop_polling()

    def on_stop(self) -> None:
        if self._widget is not None and widget_is_valid(self._widget):
            self._widget.stop_polling()
        if self._osd is not None and widget_is_valid(self._osd):
            self._osd.hide()
        self._service.stop()
        self.cancel_all_workers()
