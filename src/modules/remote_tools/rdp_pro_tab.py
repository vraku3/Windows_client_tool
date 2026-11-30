"""RDP Pro tab: saved profiles, .rdp import/export, display & redirection options,
LAN/Gaming low-latency preset, pre-connect port probe, Credential Manager, and
Quick Assist / Remote Assistance launchers.

All styling is driven via QSS objectNames and core.table_ui.set_role().
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from core.table_ui import set_role
from core.widget_life import widget_is_valid
from core.worker import Worker
from modules.remote_tools import rdp_manager as rm

logger = logging.getLogger(__name__)

_RESOLUTION_PRESETS = [
    ("1920 x 1080 (Full HD)", 1920, 1080),
    ("2560 x 1440 (QHD)", 2560, 1440),
    ("3840 x 2160 (4K UHD)", 3840, 2160),
    ("1600 x 900 (HD+)", 1600, 900),
    ("1366 x 768 (Laptop)", 1366, 768),
    ("1280 x 720 (HD)", 1280, 720),
    ("Custom", 0, 0),
]

_AUDIO_MODES = [
    ("Play on this computer (Local)", 0),
    ("Play on remote computer", 1),
    ("Do not play (Muted)", 2),
]


class RdpProTab(QWidget):
    """Saved-profile RDP manager and launcher tab."""

    def __init__(
        self,
        parent: Optional[QWidget] = None,
        profiles_path: Optional[str | Path] = None,
    ):
        super().__init__(parent)
        self._profiles_path = profiles_path
        self._profiles: List[rm.RdpProfile] = []
        self._workers: List[Worker] = []
        self._updating_form = False

        self._build_ui()
        self._reload_profiles()
        self._creds_loaded = False

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self._creds_loaded:
            self._creds_loaded = True
            self._refresh_credentials()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(6, 6, 6, 6)
        outer.setSpacing(8)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._build_left_pane())
        splitter.addWidget(self._build_right_pane())
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)
        outer.addWidget(splitter, 1)

    def _build_left_pane(self) -> QWidget:
        card = QFrame()
        card.setObjectName("secPanelCard")
        layout = QVBoxLayout(card)
        layout.setSpacing(8)

        title = QLabel("Saved RDP Profiles")
        title.setObjectName("secCardTitle")
        layout.addWidget(title)

        self._profile_list = QListWidget()
        self._profile_list.currentRowChanged.connect(self._on_profile_selected)
        self._profile_list.itemDoubleClicked.connect(lambda _item: self._connect_rdp())
        layout.addWidget(self._profile_list, 1)

        row1 = QHBoxLayout()
        self._add_btn = QPushButton("Add")
        self._add_btn.setObjectName("compactBtn")
        self._add_btn.clicked.connect(self._add_profile)
        self._save_btn = QPushButton("Save")
        self._save_btn.setObjectName("compactBtn")
        self._save_btn.clicked.connect(self._save_current_profile)
        self._del_btn = QPushButton("Delete")
        self._del_btn.setObjectName("compactBtn")
        self._del_btn.clicked.connect(self._delete_profile)
        row1.addWidget(self._add_btn)
        row1.addWidget(self._save_btn)
        row1.addWidget(self._del_btn)
        layout.addLayout(row1)

        row2 = QHBoxLayout()
        self._import_btn = QPushButton("Import .rdp")
        self._import_btn.setObjectName("compactBtn")
        self._import_btn.clicked.connect(self._import_rdp)
        self._export_btn = QPushButton("Export .rdp")
        self._export_btn.setObjectName("compactBtn")
        self._export_btn.clicked.connect(self._export_rdp)
        row2.addWidget(self._import_btn)
        row2.addWidget(self._export_btn)
        layout.addLayout(row2)

        return card

    def _build_right_pane(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 0, 4, 4)
        layout.setSpacing(10)

        # --- Connection card ---
        conn_card = QFrame()
        conn_card.setObjectName("secPanelCard")
        conn_lay = QVBoxLayout(conn_card)
        conn_title = QLabel("Connection")
        conn_title.setObjectName("secCardTitle")
        conn_lay.addWidget(conn_title)

        form = QFormLayout()
        self._name_edit = QLineEdit()
        self._name_edit.setPlaceholderText("e.g. Living Room Gaming PC")
        form.addRow("Profile Name:", self._name_edit)

        host_row = QHBoxLayout()
        self._host_edit = QLineEdit()
        self._host_edit.setPlaceholderText("192.168.1.50 or hostname")
        self._port_spin = QSpinBox()
        self._port_spin.setRange(1, 65535)
        self._port_spin.setValue(3389)
        host_row.addWidget(self._host_edit, 1)
        host_row.addWidget(QLabel("Port:"))
        host_row.addWidget(self._port_spin)
        form.addRow("Host:", host_row)

        user_tag_row = QHBoxLayout()
        self._user_edit = QLineEdit()
        self._user_edit.setPlaceholderText(r"Optional (e.g. .\User or user)")
        self._tag_edit = QLineEdit()
        self._tag_edit.setPlaceholderText("Tag (e.g. Gaming, Lab, NAS)")
        user_tag_row.addWidget(self._user_edit, 1)
        user_tag_row.addWidget(QLabel("Tag:"))
        user_tag_row.addWidget(self._tag_edit, 1)
        form.addRow("Username:", user_tag_row)

        conn_lay.addLayout(form)

        # Action bar: Port Test + Connect
        action_row = QHBoxLayout()
        self._probe_btn = QPushButton("Pre-Connect Port Test")
        self._probe_btn.clicked.connect(self._probe_port)
        self._connect_btn = QPushButton("Connect (mstsc)")
        self._connect_btn.setObjectName("secPrimaryBtn")
        self._connect_btn.clicked.connect(self._connect_rdp)
        self._probe_status = QLabel("")
        set_role(self._probe_status, "muted")
        action_row.addWidget(self._connect_btn)
        action_row.addWidget(self._probe_btn)
        action_row.addWidget(self._probe_status, 1)
        conn_lay.addLayout(action_row)
        layout.addWidget(conn_card)

        # --- Display & Session card ---
        disp_card = QFrame()
        disp_card.setObjectName("secPanelCard")
        disp_lay = QVBoxLayout(disp_card)
        disp_title = QLabel("Display & Session")
        disp_title.setObjectName("secCardTitle")
        disp_lay.addWidget(disp_title)

        disp_grid = QGridLayout()
        self._fullscreen_cb = QCheckBox("Fullscreen")
        self._fullscreen_cb.setChecked(True)
        self._multimon_cb = QCheckBox("Use all monitors (Multi-Monitor)")
        self._admin_cb = QCheckBox("Admin / Console session (/admin)")
        self._public_cb = QCheckBox("Public mode (/public — no local cache)")
        disp_grid.addWidget(self._fullscreen_cb, 0, 0)
        disp_grid.addWidget(self._multimon_cb, 0, 1)
        disp_grid.addWidget(self._admin_cb, 1, 0)
        disp_grid.addWidget(self._public_cb, 1, 1)
        disp_lay.addLayout(disp_grid)

        res_row = QHBoxLayout()
        res_row.addWidget(QLabel("Resolution:"))
        self._res_combo = QComboBox()
        for label, _w, _h in _RESOLUTION_PRESETS:
            self._res_combo.addItem(label)
        self._res_combo.currentIndexChanged.connect(self._on_resolution_preset)
        res_row.addWidget(self._res_combo)

        self._width_spin = QSpinBox()
        self._width_spin.setRange(640, 7680)
        self._width_spin.setValue(1920)
        self._height_spin = QSpinBox()
        self._height_spin.setRange(480, 4320)
        self._height_spin.setValue(1080)
        res_row.addWidget(QLabel("W:"))
        res_row.addWidget(self._width_spin)
        res_row.addWidget(QLabel("H:"))
        res_row.addWidget(self._height_spin)
        res_row.addStretch()
        disp_lay.addLayout(res_row)
        layout.addWidget(disp_card)

        # --- Redirection & Performance card ---
        redir_card = QFrame()
        redir_card.setObjectName("secPanelCard")
        redir_lay = QVBoxLayout(redir_card)
        redir_title = QLabel("Local Resources & Performance")
        redir_title.setObjectName("secCardTitle")
        redir_lay.addWidget(redir_title)

        redir_grid = QGridLayout()
        self._clipboard_cb = QCheckBox("Clipboard")
        self._clipboard_cb.setChecked(True)
        self._drives_cb = QCheckBox("Redirect Local Drives")
        self._printers_cb = QCheckBox("Redirect Printers")
        self._smartcards_cb = QCheckBox("Redirect Smart Cards")
        redir_grid.addWidget(self._clipboard_cb, 0, 0)
        redir_grid.addWidget(self._drives_cb, 0, 1)
        redir_grid.addWidget(self._printers_cb, 1, 0)
        redir_grid.addWidget(self._smartcards_cb, 1, 1)
        redir_lay.addLayout(redir_grid)

        audio_row = QHBoxLayout()
        audio_row.addWidget(QLabel("Remote Audio:"))
        self._audio_combo = QComboBox()
        for label, code in _AUDIO_MODES:
            self._audio_combo.addItem(label, code)
        audio_row.addWidget(self._audio_combo)
        audio_row.addStretch()
        redir_lay.addLayout(audio_row)

        self._lan_gaming_cb = QCheckBox("LAN / Gaming Low-Latency Preset")
        self._lan_gaming_cb.setToolTip(
            "Sets networkautodetect=0, connection type=6 (LAN), compression=0, "
            "32-bit color, font smoothing, and desktop composition."
        )
        redir_lay.addWidget(self._lan_gaming_cb)
        layout.addWidget(redir_card)

        # --- Credentials & Remote Assistance Tools card ---
        tools_card = QFrame()
        tools_card.setObjectName("secPanelCard")
        tools_lay = QVBoxLayout(tools_card)
        tools_title = QLabel("Credentials, History & Windows Assistance")
        tools_title.setObjectName("secCardTitle")
        tools_lay.addWidget(tools_title)

        cred_row = QHBoxLayout()
        self._save_cred_btn = QPushButton("Save Credential (cmdkey)")
        self._save_cred_btn.setObjectName("compactBtn")
        self._save_cred_btn.clicked.connect(self._save_credential)
        self._del_cred_btn = QPushButton("Delete Credential")
        self._del_cred_btn.setObjectName("compactBtn")
        self._del_cred_btn.clicked.connect(self._delete_credential)
        self._clear_mru_btn = QPushButton("Clear mstsc History")
        self._clear_mru_btn.setObjectName("compactBtn")
        self._clear_mru_btn.clicked.connect(self._clear_mru)
        cred_row.addWidget(self._save_cred_btn)
        cred_row.addWidget(self._del_cred_btn)
        cred_row.addWidget(self._clear_mru_btn)
        cred_row.addStretch()
        tools_lay.addLayout(cred_row)

        self._cred_info = QLabel("Saved RDP credentials: checking...")
        set_role(self._cred_info, "muted")
        self._cred_info.setWordWrap(True)
        tools_lay.addWidget(self._cred_info)

        assist_row = QHBoxLayout()
        self._qa_btn = QPushButton("Launch Quick Assist")
        self._qa_btn.setObjectName("compactBtn")
        self._qa_btn.clicked.connect(self._launch_quick_assist)
        self._msra_btn = QPushButton("Launch Remote Assistance (msra)")
        self._msra_btn.setObjectName("compactBtn")
        self._msra_btn.clicked.connect(self._launch_remote_assistance)
        assist_row.addWidget(self._qa_btn)
        assist_row.addWidget(self._msra_btn)
        assist_row.addStretch()
        tools_lay.addLayout(assist_row)

        self._tools_status = QLabel("")
        set_role(self._tools_status, "muted")
        tools_lay.addWidget(self._tools_status)
        layout.addWidget(tools_card)

        layout.addStretch()
        scroll.setWidget(container)
        return scroll

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def set_host(self, host: str, port: int = 3389) -> None:
        """Populate host and port (used when LAN Discovery hands off a host)."""
        clean = host.strip()
        if not clean:
            return
        self._host_edit.setText(clean)
        if 1 <= int(port) <= 65535:
            self._port_spin.setValue(int(port))
        if not self._name_edit.text().strip():
            self._name_edit.setText(clean)
        self._probe_status.setText(f"Target set to {clean}:{self._port_spin.value()}")
        set_role(self._probe_status, "statusInfo")

    def cancel_all(self) -> None:
        """Cancel all running background workers."""
        for w in self._workers:
            w.cancel()
        self._workers.clear()

    # ------------------------------------------------------------------
    # Profile CRUD & .rdp Import/Export
    # ------------------------------------------------------------------

    def _reload_profiles(self) -> None:
        self._profiles = rm.load_profiles(self._profiles_path)
        self._refresh_profile_list()

    def _refresh_profile_list(self, select_row: int = -1) -> None:
        self._profile_list.blockSignals(True)
        self._profile_list.clear()
        for prof in self._profiles:
            tag_part = f" [{prof.tag}]" if prof.tag else ""
            port_part = f":{prof.port}" if prof.port != 3389 else ""
            item = QListWidgetItem(f"{prof.name}{tag_part}\n{prof.host}{port_part}")
            self._profile_list.addItem(item)
        self._profile_list.blockSignals(False)
        if 0 <= select_row < len(self._profiles):
            self._profile_list.setCurrentRow(select_row)
            self._populate_form(self._profiles[select_row])

    def _on_profile_selected(self, row: int) -> None:
        if 0 <= row < len(self._profiles):
            self._populate_form(self._profiles[row])

    def _populate_form(self, p: rm.RdpProfile) -> None:
        self._updating_form = True
        try:
            self._name_edit.setText(p.name)
            self._host_edit.setText(p.host)
            self._port_spin.setValue(p.port)
            self._user_edit.setText(p.username)
            self._tag_edit.setText(p.tag)
            self._fullscreen_cb.setChecked(p.fullscreen)
            self._multimon_cb.setChecked(p.multimon)
            self._width_spin.setValue(p.width)
            self._height_spin.setValue(p.height)
            matched_idx = len(_RESOLUTION_PRESETS) - 1
            for idx, (_label, w, h) in enumerate(_RESOLUTION_PRESETS):
                if w == p.width and h == p.height:
                    matched_idx = idx
                    break
            self._res_combo.setCurrentIndex(matched_idx)
            self._admin_cb.setChecked(p.admin_session)
            self._public_cb.setChecked(p.public_mode)
            self._clipboard_cb.setChecked(p.clipboard)
            audio_idx = self._audio_combo.findData(p.audio_mode)
            self._audio_combo.setCurrentIndex(audio_idx if audio_idx >= 0 else 0)
            self._drives_cb.setChecked(p.redirect_drives)
            self._printers_cb.setChecked(p.redirect_printers)
            self._smartcards_cb.setChecked(p.redirect_smartcards)
            self._lan_gaming_cb.setChecked(p.lan_gaming_preset)
        finally:
            self._updating_form = False

    def _read_form(self) -> rm.RdpProfile:
        host = self._host_edit.text().strip()
        name = self._name_edit.text().strip() or host or "New RDP Profile"
        return rm.RdpProfile(
            name=name,
            host=host,
            port=self._port_spin.value(),
            username=self._user_edit.text().strip(),
            tag=self._tag_edit.text().strip(),
            fullscreen=self._fullscreen_cb.isChecked(),
            multimon=self._multimon_cb.isChecked(),
            width=self._width_spin.value(),
            height=self._height_spin.value(),
            admin_session=self._admin_cb.isChecked(),
            public_mode=self._public_cb.isChecked(),
            clipboard=self._clipboard_cb.isChecked(),
            audio_mode=int(self._audio_combo.currentData() or 0),
            redirect_drives=self._drives_cb.isChecked(),
            redirect_printers=self._printers_cb.isChecked(),
            redirect_smartcards=self._smartcards_cb.isChecked(),
            lan_gaming_preset=self._lan_gaming_cb.isChecked(),
        )

    def _on_resolution_preset(self, index: int) -> None:
        if self._updating_form or not (0 <= index < len(_RESOLUTION_PRESETS)):
            return
        _label, w, h = _RESOLUTION_PRESETS[index]
        if w > 0 and h > 0:
            self._width_spin.setValue(w)
            self._height_spin.setValue(h)

    def _add_profile(self) -> None:
        self._profile_list.clearSelection()
        self._profile_list.setCurrentRow(-1)
        self._populate_form(rm.RdpProfile(name="", host=""))
        self._name_edit.setFocus()

    def _save_current_profile(self) -> None:
        profile = self._read_form()
        if not profile.host:
            self._probe_status.setText("Enter a host before saving.")
            set_role(self._probe_status, "statusWarning")
            return
        row = self._profile_list.currentRow()
        if 0 <= row < len(self._profiles):
            self._profiles[row] = profile
            target_row = row
        else:
            self._profiles.append(profile)
            target_row = len(self._profiles) - 1
        rm.save_profiles(self._profiles, self._profiles_path)
        self._refresh_profile_list(select_row=target_row)
        self._probe_status.setText(f"Saved profile '{profile.name}'.")
        set_role(self._probe_status, "statusSuccess")

    def _delete_profile(self) -> None:
        row = self._profile_list.currentRow()
        if not (0 <= row < len(self._profiles)):
            return
        removed = self._profiles.pop(row)
        rm.save_profiles(self._profiles, self._profiles_path)
        next_row = min(row, len(self._profiles) - 1)
        self._refresh_profile_list(select_row=next_row)
        self._probe_status.setText(f"Deleted profile '{removed.name}'.")
        set_role(self._probe_status, "statusInfo")

    def _import_rdp(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Import .rdp File", "", "RDP Files (*.rdp);;All Files (*)"
        )
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            prof = rm.parse_rdp_file(text, default_name=Path(path).stem)
        except OSError as exc:
            self._probe_status.setText(f"Import failed: {exc}")
            set_role(self._probe_status, "statusError")
            return
        self._profiles.append(prof)
        rm.save_profiles(self._profiles, self._profiles_path)
        self._refresh_profile_list(select_row=len(self._profiles) - 1)
        self._probe_status.setText(f"Imported '{prof.name}'.")
        set_role(self._probe_status, "statusSuccess")

    def _export_rdp(self) -> None:
        prof = self._read_form()
        if not prof.host:
            self._probe_status.setText("Enter a host before exporting.")
            set_role(self._probe_status, "statusWarning")
            return
        default_file = f"{prof.name.replace(' ', '_')}.rdp"
        path, _ = QFileDialog.getSaveFileName(
            self, "Export .rdp File", default_file, "RDP Files (*.rdp);;All Files (*)"
        )
        if not path:
            return
        try:
            Path(path).write_text(rm.build_rdp_file(prof), encoding="utf-8")
            self._probe_status.setText(f"Exported to {Path(path).name}.")
            set_role(self._probe_status, "statusSuccess")
        except OSError as exc:
            self._probe_status.setText(f"Export failed: {exc}")
            set_role(self._probe_status, "statusError")

    # ------------------------------------------------------------------
    # Actions & Background Workers
    # ------------------------------------------------------------------

    def _probe_port(self) -> None:
        host = self._host_edit.text().strip()
        port = self._port_spin.value()
        if not host:
            self._probe_status.setText("Enter a host to test.")
            set_role(self._probe_status, "statusWarning")
            return

        self._probe_btn.setEnabled(False)
        self._probe_status.setText(f"Testing {host}:{port}...")
        set_role(self._probe_status, "statusInfo")

        def work(_worker):
            return rm.probe_tcp_port(host, port, timeout=1.5)

        def on_result(res):
            if not widget_is_valid(self):
                return
            self._probe_btn.setEnabled(True)
            ok, _rtt, detail = res
            self._probe_status.setText(f"{host}:{port} — {detail}")
            set_role(self._probe_status, "statusSuccess" if ok else "statusError")

        def on_error(err: str):
            if not widget_is_valid(self):
                return
            self._probe_btn.setEnabled(True)
            self._probe_status.setText(f"Probe error: {err}")
            set_role(self._probe_status, "statusError")

        w = Worker(work)
        w.signals.result.connect(on_result)
        w.signals.error.connect(on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _connect_rdp(self) -> None:
        prof = self._read_form()
        ok, msg = rm.launch_rdp(prof)
        self._probe_status.setText(msg)
        set_role(self._probe_status, "statusSuccess" if ok else "statusError")

    def _refresh_credentials(self) -> None:
        def work(_worker):
            return rm.list_rdp_credentials()

        def on_result(targets: List[str]):
            if not widget_is_valid(self):
                return
            if targets:
                self._cred_info.setText(
                    f"Saved RDP credentials ({len(targets)}): " + ", ".join(targets)
                )
            else:
                self._cred_info.setText("Saved RDP credentials: none found (TERMSRV/*)")
            set_role(self._cred_info, "muted")

        w = Worker(work)
        w.signals.result.connect(on_result)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _save_credential(self) -> None:
        host = self._host_edit.text().strip()
        user = self._user_edit.text().strip()
        if not host:
            self._tools_status.setText("Enter a host first.")
            set_role(self._tools_status, "statusWarning")
            return
        if not user:
            user, ok = QInputDialog.getText(
                self, "Save RDP Credential", f"Username for {host}:"
            )
            if not ok or not user.strip():
                return
        password, ok = QInputDialog.getText(
            self,
            "Save RDP Credential",
            f"Password for {user}@{host}:",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return

        def work(_worker):
            return rm.save_rdp_credential(host, user, password)

        def on_result(res):
            if not widget_is_valid(self):
                return
            success, msg = res
            self._tools_status.setText(msg)
            set_role(self._tools_status, "statusSuccess" if success else "statusError")
            if success:
                self._refresh_credentials()

        w = Worker(work)
        w.signals.result.connect(on_result)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _delete_credential(self) -> None:
        host = self._host_edit.text().strip()
        if not host:
            self._tools_status.setText("Enter the host whose credential you want to delete.")
            set_role(self._tools_status, "statusWarning")
            return

        def work(_worker):
            return rm.delete_rdp_credential(host)

        def on_result(res):
            if not widget_is_valid(self):
                return
            success, msg = res
            self._tools_status.setText(msg)
            set_role(self._tools_status, "statusSuccess" if success else "statusError")
            if success:
                self._refresh_credentials()

        w = Worker(work)
        w.signals.result.connect(on_result)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _clear_mru(self) -> None:
        reply = QMessageBox.question(
            self,
            "Clear mstsc History",
            "Remove all saved Remote Desktop MRU entries and server keys for the current user?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = rm.clear_mstsc_history()
        self._tools_status.setText(msg)
        set_role(self._tools_status, "statusSuccess" if ok else "statusError")

    def _launch_quick_assist(self) -> None:
        ok, msg = rm.launch_quick_assist()
        self._tools_status.setText(msg)
        set_role(self._tools_status, "statusSuccess" if ok else "statusError")

    def _launch_remote_assistance(self) -> None:
        ok, msg = rm.launch_remote_assistance()
        self._tools_status.setText(msg)
        set_role(self._tools_status, "statusSuccess" if ok else "statusError")
