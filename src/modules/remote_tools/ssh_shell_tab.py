"""SSH Client & SCP, Keys & Config, Reachability Probe, and WinRS Console tab.

All styling is driven via QSS objectNames and core.table_ui.set_role().
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtGui import QColor, QGuiApplication
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.semantic_colors import semantic
from core.table_ui import centered_item, fit_last, fit_table, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.remote_tools import ssh_manager as sm
from ui.table_style import apply_table_style

logger = logging.getLogger(__name__)


class _KeyGenDialog(QDialog):
    """Dialog to collect parameters for generating an ed25519 SSH key pair."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Generate ed25519 SSH Key")
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.name_edit = QLineEdit("id_ed25519_winclient")
        self.comment_edit = QLineEdit()
        self.comment_edit.setPlaceholderText("user@pc (optional)")
        self.pass_edit = QLineEdit()
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_edit.setPlaceholderText("Leave blank for no passphrase")
        form.addRow("Key Name:", self.name_edit)
        form.addRow("Comment:", self.comment_edit)
        form.addRow("Passphrase:", self.pass_edit)
        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class _SshConfigEntryDialog(QDialog):
    """Dialog to add or edit a Host block in ~/.ssh/config."""

    def __init__(
        self,
        entry: Optional[sm.SshConfigEntry] = None,
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Edit SSH Config Host" if entry else "Add SSH Config Host")
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.host_edit = QLineEdit(entry.host if entry else "")
        self.host_edit.setPlaceholderText("Alias (e.g. homelab)")
        self.hostname_edit = QLineEdit(entry.hostname if entry else "")
        self.hostname_edit.setPlaceholderText("192.168.1.50 or hostname")
        self.user_edit = QLineEdit(entry.user if entry else "")
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(entry.port if entry else 22)
        self.identity_edit = QLineEdit(entry.identity_file if entry else "")
        self.identity_edit.setPlaceholderText("~/.ssh/id_ed25519 (optional)")

        form.addRow("Host Alias:", self.host_edit)
        form.addRow("HostName:", self.hostname_edit)
        form.addRow("User:", self.user_edit)
        form.addRow("Port:", self.port_spin)
        form.addRow("IdentityFile:", self.identity_edit)
        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def to_entry(self) -> sm.SshConfigEntry:
        return sm.SshConfigEntry(
            host=self.host_edit.text().strip(),
            hostname=self.hostname_edit.text().strip(),
            user=self.user_edit.text().strip(),
            port=self.port_spin.value(),
            identity_file=self.identity_edit.text().strip(),
        )


class SshShellTab(QWidget):
    """Combined SSH Client/SCP, Keys & Config, Reachability Probe, and WinRS Console."""

    def __init__(
        self,
        parent: Optional[QWidget] = None,
        ssh_dir: Optional[str | Path] = None,
        config_path: Optional[str | Path] = None,
    ):
        super().__init__(parent)
        self._ssh_dir = ssh_dir
        self._config_path = config_path
        self._workers: List[Worker] = []
        self._ssh_cmd_worker: Optional[Worker] = None
        self._winrs_worker: Optional[Worker] = None
        self._keys_cache: List[sm.SshKeyInfo] = []
        self._config_cache: List[sm.SshConfigEntry] = []

        self._build_ui()
        self._refresh_keys()
        self._refresh_ssh_config()
        self._refresh_authorized_keys()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def set_host(self, host: str) -> None:
        """Populate host across SSH Client, Reachability Probe, and WinRS Console."""
        clean = host.strip()
        if not clean:
            return
        self._ssh_host.setText(clean)
        self._probe_host.setText(clean)
        self._winrs_host.setText(clean)

    def cancel_all(self) -> None:
        """Cancel all active background workers."""
        for w in self._workers:
            w.cancel()
        self._workers.clear()
        self._ssh_cmd_worker = None
        self._winrs_worker = None

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(6, 6, 6, 6)
        outer.setSpacing(6)

        self._subtabs = QTabWidget()
        self._subtabs.addTab(self._build_ssh_scp_tab(), "SSH Client && SCP")
        self._subtabs.addTab(self._build_keys_config_tab(), "Keys && Config")
        self._subtabs.addTab(self._build_probe_tab(), "Reachability Probe")
        self._subtabs.addTab(self._build_winrs_tab(), "WinRS Console")
        outer.addWidget(self._subtabs, 1)

    # --- Sub-tab 1: SSH Client & SCP ---

    def _build_ssh_scp_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(8)

        # Connection card
        conn_card = QFrame()
        conn_card.setObjectName("secPanelCard")
        conn_lay = QVBoxLayout(conn_card)
        title = QLabel("SSH Target")
        title.setObjectName("secCardTitle")
        conn_lay.addWidget(title)

        row1 = QHBoxLayout()
        self._ssh_host = QLineEdit()
        self._ssh_host.setPlaceholderText("hostname or IP")
        self._ssh_user = QLineEdit()
        self._ssh_user.setPlaceholderText("user (optional)")
        self._ssh_port = QSpinBox()
        self._ssh_port.setRange(1, 65535)
        self._ssh_port.setValue(22)
        row1.addWidget(QLabel("Host:"))
        row1.addWidget(self._ssh_host, 2)
        row1.addWidget(QLabel("User:"))
        row1.addWidget(self._ssh_user, 1)
        row1.addWidget(QLabel("Port:"))
        row1.addWidget(self._ssh_port)
        conn_lay.addLayout(row1)

        row2 = QHBoxLayout()
        self._ssh_key = QLineEdit()
        self._ssh_key.setPlaceholderText("Identity key file (optional, e.g. ~/.ssh/id_ed25519)")
        browse_key = QPushButton("Browse")
        browse_key.setObjectName("compactBtn")
        browse_key.clicked.connect(self._browse_ssh_key)
        self._open_term_btn = QPushButton("Open in Terminal")
        self._open_term_btn.setObjectName("secPrimaryBtn")
        self._open_term_btn.clicked.connect(self._open_ssh_terminal)
        row2.addWidget(QLabel("Key:"))
        row2.addWidget(self._ssh_key, 1)
        row2.addWidget(browse_key)
        row2.addWidget(self._open_term_btn)
        conn_lay.addLayout(row2)
        layout.addWidget(conn_card)

        # One-shot command card
        cmd_card = QFrame()
        cmd_card.setObjectName("secPanelCard")
        cmd_lay = QVBoxLayout(cmd_card)
        cmd_title = QLabel("One-Shot SSH Command")
        cmd_title.setObjectName("secCardTitle")
        cmd_lay.addWidget(cmd_title)

        cmd_row = QHBoxLayout()
        self._ssh_cmd = QLineEdit()
        self._ssh_cmd.setPlaceholderText("e.g. uname -a && uptime")
        self._ssh_cmd.returnPressed.connect(self._run_ssh_command)
        self._ssh_run_btn = QPushButton("Run")
        self._ssh_run_btn.setObjectName("compactBtn")
        self._ssh_run_btn.clicked.connect(self._run_ssh_command)
        self._ssh_cancel_btn = QPushButton("Cancel")
        self._ssh_cancel_btn.setObjectName("compactBtn")
        self._ssh_cancel_btn.setEnabled(False)
        self._ssh_cancel_btn.clicked.connect(self._cancel_ssh_command)
        self._ssh_copy_btn = QPushButton("Copy")
        self._ssh_copy_btn.setObjectName("compactBtn")
        self._ssh_copy_btn.clicked.connect(
            lambda: self._copy_text(self._ssh_output.toPlainText(), self._ssh_status)
        )
        cmd_row.addWidget(self._ssh_cmd, 1)
        cmd_row.addWidget(self._ssh_run_btn)
        cmd_row.addWidget(self._ssh_cancel_btn)
        cmd_row.addWidget(self._ssh_copy_btn)
        cmd_lay.addLayout(cmd_row)

        self._ssh_output = QPlainTextEdit()
        self._ssh_output.setObjectName("mono")
        self._ssh_output.setReadOnly(True)
        self._ssh_output.setPlaceholderText("SSH command output appears here...")
        cmd_lay.addWidget(self._ssh_output, 1)

        self._ssh_status = QLabel("")
        set_role(self._ssh_status, "muted")
        cmd_lay.addWidget(self._ssh_status)
        layout.addWidget(cmd_card, 1)

        # Quick SCP card
        scp_card = QFrame()
        scp_card.setObjectName("secPanelCard")
        scp_lay = QVBoxLayout(scp_card)
        scp_title = QLabel("Quick SCP File Transfer")
        scp_title.setObjectName("secCardTitle")
        scp_lay.addWidget(scp_title)

        scp_row1 = QHBoxLayout()
        self._scp_dir_combo = QComboBox()
        self._scp_dir_combo.addItem("Upload (Local -> Remote)", "upload")
        self._scp_dir_combo.addItem("Download (Remote -> Local)", "download")
        self._scp_local = QLineEdit()
        self._scp_local.setPlaceholderText("Local file or folder path")
        scp_browse = QPushButton("Browse")
        scp_browse.setObjectName("compactBtn")
        scp_browse.clicked.connect(self._browse_scp_local)
        scp_row1.addWidget(self._scp_dir_combo)
        scp_row1.addWidget(self._scp_local, 1)
        scp_row1.addWidget(scp_browse)
        scp_lay.addLayout(scp_row1)

        scp_row2 = QHBoxLayout()
        self._scp_remote = QLineEdit()
        self._scp_remote.setPlaceholderText("Remote spec (e.g. /tmp/file.txt or user@host:/path)")
        self._scp_go_btn = QPushButton("Transfer (SCP)")
        self._scp_go_btn.setObjectName("compactBtn")
        self._scp_go_btn.clicked.connect(self._run_scp)
        self._scp_status = QLabel("")
        set_role(self._scp_status, "muted")
        scp_row2.addWidget(QLabel("Remote:"))
        scp_row2.addWidget(self._scp_remote, 1)
        scp_row2.addWidget(self._scp_go_btn)
        scp_lay.addLayout(scp_row2)
        scp_lay.addWidget(self._scp_status)
        layout.addWidget(scp_card)

        return page

    # --- Sub-tab 2: Keys & Config ---

    def _build_keys_config_tab(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(10)

        # Local SSH keys card
        keys_card = QFrame()
        keys_card.setObjectName("secPanelCard")
        keys_lay = QVBoxLayout(keys_card)
        keys_title = QLabel("Local SSH Keys (~/.ssh)")
        keys_title.setObjectName("secCardTitle")
        keys_lay.addWidget(keys_title)

        keys_bar = QHBoxLayout()
        self._keys_refresh_btn = QPushButton("Refresh")
        self._keys_refresh_btn.setObjectName("compactBtn")
        self._keys_refresh_btn.clicked.connect(self._refresh_keys)
        self._keys_gen_btn = QPushButton("Generate ed25519 Key")
        self._keys_gen_btn.setObjectName("secPrimaryBtn")
        self._keys_gen_btn.clicked.connect(self._generate_key)
        self._keys_copy_btn = QPushButton("Copy Public Key")
        self._keys_copy_btn.setObjectName("compactBtn")
        self._keys_copy_btn.clicked.connect(self._copy_selected_pubkey)
        self._keys_status = QLabel("")
        set_role(self._keys_status, "muted")
        keys_bar.addWidget(self._keys_gen_btn)
        keys_bar.addWidget(self._keys_copy_btn)
        keys_bar.addWidget(self._keys_refresh_btn)
        keys_bar.addWidget(self._keys_status, 1)
        keys_lay.addLayout(keys_bar)

        self._keys_table = QTableWidget(0, 4)
        self._keys_table.setHorizontalHeaderLabels(["Name", "Type", "Fingerprint", "Comment"])
        self._keys_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._keys_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._keys_table.verticalHeader().setVisible(False)
        apply_table_style(self._keys_table)
        fit_table(self._keys_table, stretch=(2, 3), content=(0, 1))
        self._keys_table.setMinimumHeight(130)
        keys_lay.addWidget(self._keys_table)
        layout.addWidget(keys_card)

        # ~/.ssh/config card
        cfg_card = QFrame()
        cfg_card.setObjectName("secPanelCard")
        cfg_lay = QVBoxLayout(cfg_card)
        cfg_title = QLabel("SSH Config (~/.ssh/config)")
        cfg_title.setObjectName("secCardTitle")
        cfg_lay.addWidget(cfg_title)

        cfg_bar = QHBoxLayout()
        cfg_add = QPushButton("Add")
        cfg_add.setObjectName("compactBtn")
        cfg_add.clicked.connect(self._add_ssh_config)
        cfg_edit = QPushButton("Edit")
        cfg_edit.setObjectName("compactBtn")
        cfg_edit.clicked.connect(self._edit_ssh_config)
        cfg_del = QPushButton("Delete")
        cfg_del.setObjectName("compactBtn")
        cfg_del.clicked.connect(self._delete_ssh_config)
        cfg_conn = QPushButton("Connect")
        cfg_conn.setObjectName("secPrimaryBtn")
        cfg_conn.clicked.connect(self._connect_ssh_config)
        self._cfg_status = QLabel("")
        set_role(self._cfg_status, "muted")
        cfg_bar.addWidget(cfg_add)
        cfg_bar.addWidget(cfg_edit)
        cfg_bar.addWidget(cfg_del)
        cfg_bar.addWidget(cfg_conn)
        cfg_bar.addWidget(self._cfg_status, 1)
        cfg_lay.addLayout(cfg_bar)

        self._cfg_table = QTableWidget(0, 5)
        self._cfg_table.setHorizontalHeaderLabels(
            ["Host Alias", "HostName", "User", "Port", "IdentityFile"]
        )
        self._cfg_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._cfg_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._cfg_table.verticalHeader().setVisible(False)
        apply_table_style(self._cfg_table)
        fit_table(self._cfg_table, stretch=(1, 4), content=(0, 2, 3))
        self._cfg_table.setMinimumHeight(140)
        cfg_lay.addWidget(self._cfg_table)
        layout.addWidget(cfg_card)

        # authorized_keys card
        ak_card = QFrame()
        ak_card.setObjectName("secPanelCard")
        ak_lay = QVBoxLayout(ak_card)
        ak_title = QLabel("Authorized Keys (OpenSSH Server)")
        ak_title.setObjectName("secCardTitle")
        ak_lay.addWidget(ak_title)

        ak_mode_row = QHBoxLayout()
        self._ak_user_radio = QRadioButton("User (~/.ssh/authorized_keys)")
        self._ak_user_radio.setChecked(True)
        self._ak_admin_radio = QRadioButton(
            r"Administrators (%ProgramData%\ssh\administrators_authorized_keys)"
        )
        self._ak_user_radio.toggled.connect(lambda _c: self._refresh_authorized_keys())
        ak_refresh = QPushButton("Refresh")
        ak_refresh.setObjectName("compactBtn")
        ak_refresh.clicked.connect(self._refresh_authorized_keys)
        ak_mode_row.addWidget(self._ak_user_radio)
        ak_mode_row.addWidget(self._ak_admin_radio)
        ak_mode_row.addStretch()
        ak_mode_row.addWidget(ak_refresh)
        ak_lay.addLayout(ak_mode_row)

        self._ak_path_label = QLabel("")
        set_role(self._ak_path_label, "muted")
        ak_lay.addWidget(self._ak_path_label)

        self._ak_list = QListWidget()
        self._ak_list.setObjectName("mono")
        self._ak_list.setMinimumHeight(100)
        ak_lay.addWidget(self._ak_list)

        ak_add_row = QHBoxLayout()
        self._ak_input = QLineEdit()
        self._ak_input.setPlaceholderText("Paste ssh-ed25519 / ssh-rsa public key line...")
        ak_add_btn = QPushButton("Add Key")
        ak_add_btn.setObjectName("compactBtn")
        ak_add_btn.clicked.connect(self._add_authorized_key)
        ak_rem_btn = QPushButton("Remove Selected")
        ak_rem_btn.setObjectName("compactBtn")
        ak_rem_btn.clicked.connect(self._remove_authorized_key)
        ak_add_row.addWidget(self._ak_input, 1)
        ak_add_row.addWidget(ak_add_btn)
        ak_add_row.addWidget(ak_rem_btn)
        ak_lay.addLayout(ak_add_row)

        self._ak_status = QLabel("")
        set_role(self._ak_status, "muted")
        ak_lay.addWidget(self._ak_status)
        layout.addWidget(ak_card)

        layout.addStretch()
        scroll.setWidget(page)
        return scroll

    # --- Sub-tab 3: Reachability Probe ---

    def _build_probe_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(8)

        bar_card = QFrame()
        bar_card.setObjectName("secPanelCard")
        bar_lay = QHBoxLayout(bar_card)
        bar_lay.addWidget(QLabel("Target Host:"))
        self._probe_host = QLineEdit()
        self._probe_host.setPlaceholderText("192.168.1.1 or hostname")
        self._probe_host.returnPressed.connect(self._run_probe)
        self._probe_btn = QPushButton("Probe ICMP + 7 Ports")
        self._probe_btn.setObjectName("secPrimaryBtn")
        self._probe_btn.clicked.connect(self._run_probe)
        self._probe_status = QLabel("Checks ICMP Ping + TCP 3389, 22, 445, 5985, 5986, 80, 443.")
        set_role(self._probe_status, "muted")
        bar_lay.addWidget(self._probe_host, 1)
        bar_lay.addWidget(self._probe_btn)
        bar_lay.addWidget(self._probe_status, 1)
        layout.addWidget(bar_card)

        self._probe_table = QTableWidget(0, 5)
        self._probe_table.setHorizontalHeaderLabels(
            ["Protocol", "Port", "Status", "Latency", "Detail"]
        )
        self._probe_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._probe_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._probe_table.verticalHeader().setVisible(False)
        apply_table_style(self._probe_table)
        fit_last(self._probe_table)
        layout.addWidget(self._probe_table, 1)

        return page

    # --- Sub-tab 4: WinRS Console ---

    def _build_winrs_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(8)

        top_card = QFrame()
        top_card.setObjectName("secPanelCard")
        top_lay = QVBoxLayout(top_card)

        row1 = QHBoxLayout()
        self._winrs_host = QLineEdit()
        self._winrs_host.setPlaceholderText("Remote hostname or IP")
        self._winrs_port = QSpinBox()
        self._winrs_port.setRange(1, 65535)
        self._winrs_port.setValue(5985)
        self._winrs_https = QCheckBox("HTTPS (5986)")
        self._winrs_https.toggled.connect(self._on_winrs_https_toggled)
        self._winrs_preset = QComboBox()
        self._winrs_preset.addItem("— Select Preset —", "")
        for label, cmd in sm.WINRS_PRESETS:
            self._winrs_preset.addItem(label, cmd)
        self._winrs_preset.currentIndexChanged.connect(self._on_winrs_preset)

        row1.addWidget(QLabel("Host:"))
        row1.addWidget(self._winrs_host, 2)
        row1.addWidget(QLabel("Port:"))
        row1.addWidget(self._winrs_port)
        row1.addWidget(self._winrs_https)
        row1.addWidget(QLabel("Preset:"))
        row1.addWidget(self._winrs_preset, 1)
        top_lay.addLayout(row1)

        row2 = QHBoxLayout()
        self._winrs_cmd = QLineEdit()
        self._winrs_cmd.setPlaceholderText("Command to execute via winrs...")
        self._winrs_cmd.returnPressed.connect(self._run_winrs)
        self._winrs_run_btn = QPushButton("Run")
        self._winrs_run_btn.setObjectName("secPrimaryBtn")
        self._winrs_run_btn.clicked.connect(self._run_winrs)
        self._winrs_cancel_btn = QPushButton("Cancel")
        self._winrs_cancel_btn.setObjectName("compactBtn")
        self._winrs_cancel_btn.setEnabled(False)
        self._winrs_cancel_btn.clicked.connect(self._cancel_winrs)
        self._winrs_copy_btn = QPushButton("Copy")
        self._winrs_copy_btn.setObjectName("compactBtn")
        self._winrs_copy_btn.clicked.connect(
            lambda: self._copy_text(self._winrs_output.toPlainText(), self._winrs_status)
        )
        self._winrs_save_btn = QPushButton("Save Output")
        self._winrs_save_btn.setObjectName("compactBtn")
        self._winrs_save_btn.clicked.connect(self._save_winrs_output)

        row2.addWidget(QLabel("Command:"))
        row2.addWidget(self._winrs_cmd, 1)
        row2.addWidget(self._winrs_run_btn)
        row2.addWidget(self._winrs_cancel_btn)
        row2.addWidget(self._winrs_copy_btn)
        row2.addWidget(self._winrs_save_btn)
        top_lay.addLayout(row2)
        layout.addWidget(top_card)

        self._winrs_output = QPlainTextEdit()
        self._winrs_output.setObjectName("mono")
        self._winrs_output.setReadOnly(True)
        self._winrs_output.setPlaceholderText("WinRS output appears here...")
        layout.addWidget(self._winrs_output, 1)

        self._winrs_status = QLabel("")
        set_role(self._winrs_status, "muted")
        layout.addWidget(self._winrs_status)

        return page

    # ------------------------------------------------------------------
    # SSH Client & SCP Actions
    # ------------------------------------------------------------------

    def _browse_ssh_key(self) -> None:
        start_dir = str(sm.default_ssh_dir())
        path, _ = QFileDialog.getOpenFileName(
            self, "Select SSH Private Key", start_dir, "All Files (*)"
        )
        if path:
            self._ssh_key.setText(path)

    def _open_ssh_terminal(self) -> None:
        host = self._ssh_host.text().strip()
        ok, msg = sm.open_ssh_terminal(
            host=host,
            user=self._ssh_user.text().strip(),
            port=self._ssh_port.value(),
            identity_file=self._ssh_key.text().strip(),
        )
        self._ssh_status.setText(msg)
        set_role(self._ssh_status, "statusSuccess" if ok else "statusError")

    def _run_ssh_command(self) -> None:
        host = self._ssh_host.text().strip()
        cmd = self._ssh_cmd.text().strip()
        if not host or not cmd:
            self._ssh_status.setText("Host and command are required.")
            set_role(self._ssh_status, "statusWarning")
            return

        user = self._ssh_user.text().strip()
        port = self._ssh_port.value()
        key = self._ssh_key.text().strip()

        self._ssh_output.clear()
        self._ssh_output.appendPlainText(f"$ ssh {host} {cmd}\n")
        self._ssh_run_btn.setEnabled(False)
        self._ssh_cancel_btn.setEnabled(True)
        self._ssh_status.setText("Running SSH command...")
        set_role(self._ssh_status, "statusInfo")

        def work(_worker):
            return sm.run_ssh_command(
                host=host, command=cmd, user=user, port=port, identity_file=key
            )

        w = Worker(work)
        self._ssh_cmd_worker = w

        def on_result(res):
            if not widget_is_valid(self) or self._ssh_cmd_worker is not w:
                return
            self._ssh_cmd_worker = None
            self._ssh_run_btn.setEnabled(True)
            self._ssh_cancel_btn.setEnabled(False)
            rc, out = res
            self._ssh_output.appendPlainText(out or "(no output)")
            self._ssh_status.setText(f"Exited with code {rc}")
            set_role(self._ssh_status, "statusSuccess" if rc == 0 else "statusError")

        def on_error(err: str):
            if not widget_is_valid(self) or self._ssh_cmd_worker is not w:
                return
            self._ssh_cmd_worker = None
            self._ssh_run_btn.setEnabled(True)
            self._ssh_cancel_btn.setEnabled(False)
            self._ssh_status.setText(f"Error: {err}")
            set_role(self._ssh_status, "statusError")

        w.signals.result.connect(on_result)
        w.signals.error.connect(on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _cancel_ssh_command(self) -> None:
        if self._ssh_cmd_worker is not None:
            retire([self._ssh_cmd_worker])  # keeps it alive until its own finished
            self._ssh_cmd_worker = None
        self._ssh_run_btn.setEnabled(True)
        self._ssh_cancel_btn.setEnabled(False)
        self._ssh_status.setText("Cancelled.")
        set_role(self._ssh_status, "statusWarning")

    def _browse_scp_local(self) -> None:
        direction = self._scp_dir_combo.currentData()
        if direction == "upload":
            path, _ = QFileDialog.getOpenFileName(self, "Select Local File to Upload")
        else:
            path = QFileDialog.getExistingDirectory(self, "Select Local Destination Folder")
        if path:
            self._scp_local.setText(path)

    def _run_scp(self) -> None:
        direction = str(self._scp_dir_combo.currentData() or "upload")
        local_path = self._scp_local.text().strip()
        remote_spec = self._scp_remote.text().strip()
        if not local_path or not remote_spec:
            self._scp_status.setText("Specify both local path and remote path.")
            set_role(self._scp_status, "statusWarning")
            return
        # If user typed just a remote path like /tmp/file, prepend [user@]host:
        if ":" not in remote_spec and self._ssh_host.text().strip():
            host = self._ssh_host.text().strip()
            user = self._ssh_user.text().strip()
            prefix = f"{user}@{host}" if user and "@" not in host else host
            remote_spec = f"{prefix}:{remote_spec}"

        port = self._ssh_port.value()
        key = self._ssh_key.text().strip()

        self._scp_go_btn.setEnabled(False)
        self._scp_status.setText(f"Running SCP {direction}...")
        set_role(self._scp_status, "statusInfo")

        def work(_worker):
            return sm.scp_transfer(
                direction=direction,
                local_path=local_path,
                remote_spec=remote_spec,
                port=port,
                identity_file=key,
            )

        def on_result(res):
            if not widget_is_valid(self):
                return
            self._scp_go_btn.setEnabled(True)
            ok, msg = res
            self._scp_status.setText(msg)
            set_role(self._scp_status, "statusSuccess" if ok else "statusError")

        w = Worker(work)
        w.signals.result.connect(on_result)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    # ------------------------------------------------------------------
    # Keys, ~/.ssh/config & authorized_keys Actions
    # ------------------------------------------------------------------

    def _refresh_keys(self) -> None:
        self._keys_cache = sm.list_ssh_keys(self._ssh_dir)
        self._keys_table.setRowCount(len(self._keys_cache))
        for r, k in enumerate(self._keys_cache):
            self._keys_table.setItem(r, 0, centered_item(k.name))
            self._keys_table.setItem(r, 1, centered_item(k.key_type))
            self._keys_table.setItem(r, 2, QTableWidgetItem(k.fingerprint))
            self._keys_table.setItem(r, 3, QTableWidgetItem(k.comment))
        self._keys_status.setText(f"{len(self._keys_cache)} key(s) found.")
        set_role(self._keys_status, "muted")

    def _generate_key(self) -> None:
        dlg = _KeyGenDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        name = dlg.name_edit.text().strip()
        comment = dlg.comment_edit.text().strip()
        passphrase = dlg.pass_edit.text()

        def work(_worker):
            return sm.generate_ed25519_key(
                name=name, comment=comment, passphrase=passphrase, ssh_dir=self._ssh_dir
            )

        def on_result(res):
            if not widget_is_valid(self):
                return
            ok, msg = res
            self._keys_status.setText(f"Generated {msg}" if ok else msg)
            set_role(self._keys_status, "statusSuccess" if ok else "statusError")
            if ok:
                self._refresh_keys()

        w = Worker(work)
        w.signals.result.connect(on_result)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _copy_selected_pubkey(self) -> None:
        row = self._keys_table.currentRow()
        if not (0 <= row < len(self._keys_cache)):
            self._keys_status.setText("Select a key first.")
            set_role(self._keys_status, "statusWarning")
            return
        info = self._keys_cache[row]
        if not info.has_public or not info.public_path:
            self._keys_status.setText("Selected key has no .pub file.")
            set_role(self._keys_status, "statusWarning")
            return
        try:
            pub = sm.read_public_key(info.public_path)
            self._copy_text(pub, self._keys_status, "Public key copied to clipboard.")
        except OSError as exc:
            self._keys_status.setText(f"Could not read public key: {exc}")
            set_role(self._keys_status, "statusError")

    def _refresh_ssh_config(self) -> None:
        self._config_cache = sm.parse_ssh_config(self._config_path)
        self._cfg_table.setRowCount(len(self._config_cache))
        for r, entry in enumerate(self._config_cache):
            self._cfg_table.setItem(r, 0, centered_item(entry.host))
            self._cfg_table.setItem(r, 1, QTableWidgetItem(entry.hostname))
            self._cfg_table.setItem(r, 2, centered_item(entry.user))
            self._cfg_table.setItem(r, 3, centered_item(str(entry.port)))
            self._cfg_table.setItem(r, 4, QTableWidgetItem(entry.identity_file))
        self._cfg_status.setText(f"{len(self._config_cache)} host entr(ies).")
        set_role(self._cfg_status, "muted")

    def _add_ssh_config(self) -> None:
        dlg = _SshConfigEntryDialog(parent=self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        entry = dlg.to_entry()
        if not entry.host:
            self._cfg_status.setText("Host Alias is required.")
            set_role(self._cfg_status, "statusWarning")
            return
        sm.upsert_ssh_config_entry(entry, self._config_path)
        self._refresh_ssh_config()
        self._cfg_status.setText(f"Saved Host '{entry.host}'.")
        set_role(self._cfg_status, "statusSuccess")

    def _edit_ssh_config(self) -> None:
        row = self._cfg_table.currentRow()
        if not (0 <= row < len(self._config_cache)):
            return
        dlg = _SshConfigEntryDialog(entry=self._config_cache[row], parent=self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        entry = dlg.to_entry()
        if not entry.host:
            return
        sm.upsert_ssh_config_entry(entry, self._config_path)
        self._refresh_ssh_config()
        self._cfg_status.setText(f"Updated Host '{entry.host}'.")
        set_role(self._cfg_status, "statusSuccess")

    def _delete_ssh_config(self) -> None:
        row = self._cfg_table.currentRow()
        if not (0 <= row < len(self._config_cache)):
            return
        host = self._config_cache[row].host
        if QMessageBox.question(
                self, "Delete SSH host",
                f"Remove the Host '{host}' block from {self._config_path}?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        if sm.delete_ssh_config_entry(host, self._config_path):
            self._refresh_ssh_config()
            self._cfg_status.setText(f"Deleted Host '{host}'.")
            set_role(self._cfg_status, "statusInfo")

    def _connect_ssh_config(self) -> None:
        row = self._cfg_table.currentRow()
        if not (0 <= row < len(self._config_cache)):
            return
        entry = self._config_cache[row]
        self._ssh_host.setText(entry.hostname or entry.host)
        self._ssh_user.setText(entry.user)
        self._ssh_port.setValue(entry.port)
        self._ssh_key.setText(entry.identity_file)
        self._subtabs.setCurrentIndex(0)
        self._open_ssh_terminal()

    def _refresh_authorized_keys(self) -> None:
        admin_file = self._ak_admin_radio.isChecked()
        keys, path_str = sm.read_authorized_keys(admin_file=admin_file)
        self._ak_path_label.setText(f"File: {path_str}")
        self._ak_list.clear()
        for k in keys:
            self._ak_list.addItem(k)
        self._ak_status.setText(f"{len(keys)} authorized key(s).")
        set_role(self._ak_status, "muted")

    def _add_authorized_key(self) -> None:
        pubkey = self._ak_input.text().strip()
        admin_file = self._ak_admin_radio.isChecked()
        ok, msg = sm.add_authorized_key(pubkey, admin_file=admin_file)
        self._ak_status.setText(msg)
        set_role(self._ak_status, "statusSuccess" if ok else "statusError")
        if ok:
            self._ak_input.clear()
            self._refresh_authorized_keys()

    def _remove_authorized_key(self) -> None:
        row = self._ak_list.currentRow()
        if row < 0:
            return
        admin_file = self._ak_admin_radio.isChecked()
        item = self._ak_list.item(row)
        line = item.text() if item is not None else ""
        shown = line if len(line) <= 90 else line[:60] + " … " + line[-25:]
        if QMessageBox.question(
                self, "Remove authorized key",
                f"Remove this key from {'administrators_authorized_keys' if admin_file else 'authorized_keys'}?\n\n"
                f"{shown}\n\nWhoever holds the matching private key can no longer sign in over SSH.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        ok, msg = sm.remove_authorized_key(row, admin_file=admin_file)
        self._ak_status.setText(msg)
        set_role(self._ak_status, "statusSuccess" if ok else "statusError")
        if ok:
            self._refresh_authorized_keys()

    # ------------------------------------------------------------------
    # Reachability Probe Actions
    # ------------------------------------------------------------------

    def _run_probe(self) -> None:
        host = self._probe_host.text().strip()
        if not host:
            self._probe_status.setText("Enter a host to probe.")
            set_role(self._probe_status, "statusWarning")
            return

        self._probe_btn.setEnabled(False)
        self._probe_table.setRowCount(0)
        self._probe_status.setText(f"Probing {host}...")
        set_role(self._probe_status, "statusInfo")

        def work(_worker):
            return sm.probe_host_protocols(host, timeout=1.2)

        def on_result(results: List[sm.ProtocolProbe]):
            if not widget_is_valid(self):
                return
            self._probe_btn.setEnabled(True)
            self._probe_table.setRowCount(len(results))
            open_count = 0
            for r, p in enumerate(results):
                if p.reachable:
                    open_count += 1
                self._probe_table.setItem(r, 0, centered_item(p.protocol))
                self._probe_table.setItem(
                    r, 1, centered_item(str(p.port) if p.port is not None else "ICMP")
                )
                status_item = centered_item("Reachable" if p.reachable else "Unreachable")
                status_item.setForeground(
                    QColor(semantic("success" if p.reachable else "error"))
                )
                self._probe_table.setItem(r, 2, status_item)
                lat_text = f"{p.rtt_ms:.1f} ms" if p.rtt_ms is not None else "—"
                self._probe_table.setItem(r, 3, centered_item(lat_text))
                self._probe_table.setItem(r, 4, QTableWidgetItem(p.detail))

            self._probe_status.setText(
                f"{host}: {open_count} of {len(results)} probes reachable."
            )
            set_role(
                self._probe_status,
                "statusSuccess" if open_count > 0 else "statusWarning",
            )

        def on_error(err: str):
            if not widget_is_valid(self):
                return
            self._probe_btn.setEnabled(True)
            self._probe_status.setText(f"Probe failed: {err}")
            set_role(self._probe_status, "statusError")

        w = Worker(work)
        w.signals.result.connect(on_result)
        w.signals.error.connect(on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    # ------------------------------------------------------------------
    # WinRS Console Actions
    # ------------------------------------------------------------------

    def _on_winrs_https_toggled(self, checked: bool) -> None:
        if checked and self._winrs_port.value() == 5985:
            self._winrs_port.setValue(5986)
        elif not checked and self._winrs_port.value() == 5986:
            self._winrs_port.setValue(5985)

    def _on_winrs_preset(self, index: int) -> None:
        cmd = self._winrs_preset.itemData(index)
        if cmd:
            self._winrs_cmd.setText(str(cmd))

    def _run_winrs(self) -> None:
        host = self._winrs_host.text().strip()
        cmd = self._winrs_cmd.text().strip()
        if not host or not cmd:
            self._winrs_status.setText("Host and command are required.")
            set_role(self._winrs_status, "statusWarning")
            return

        port = self._winrs_port.value()
        use_https = self._winrs_https.isChecked()
        self._winrs_output.clear()
        self._winrs_output.appendPlainText(
            f"$ winrs -r:{'https' if use_https else 'http'}://{host}:{port} {cmd}\n"
        )
        self._winrs_run_btn.setEnabled(False)
        self._winrs_cancel_btn.setEnabled(True)
        self._winrs_status.setText("Running WinRS command...")
        set_role(self._winrs_status, "statusInfo")

        def work(_worker):
            return sm.run_winrs_command(
                host=host, command=cmd, port=port, use_https=use_https
            )

        w = Worker(work)
        self._winrs_worker = w

        def on_result(res):
            if not widget_is_valid(self) or self._winrs_worker is not w:
                return
            self._winrs_worker = None
            self._winrs_run_btn.setEnabled(True)
            self._winrs_cancel_btn.setEnabled(False)
            rc, out = res
            self._winrs_output.appendPlainText(out or "(no output)")
            self._winrs_status.setText(f"Exited with code {rc}")
            set_role(self._winrs_status, "statusSuccess" if rc == 0 else "statusError")

        def on_error(err: str):
            if not widget_is_valid(self) or self._winrs_worker is not w:
                return
            self._winrs_worker = None
            self._winrs_run_btn.setEnabled(True)
            self._winrs_cancel_btn.setEnabled(False)
            self._winrs_status.setText(f"Error: {err}")
            set_role(self._winrs_status, "statusError")

        w.signals.result.connect(on_result)
        w.signals.error.connect(on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _cancel_winrs(self) -> None:
        if self._winrs_worker is not None:
            retire([self._winrs_worker])  # keeps it alive until its own finished
            self._winrs_worker = None
        self._winrs_run_btn.setEnabled(True)
        self._winrs_cancel_btn.setEnabled(False)
        self._winrs_status.setText("Cancelled.")
        set_role(self._winrs_status, "statusWarning")

    def _save_winrs_output(self) -> None:
        text = self._winrs_output.toPlainText()
        if not text:
            self._winrs_status.setText("Nothing to save.")
            set_role(self._winrs_status, "statusWarning")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save WinRS Output", "winrs_output.txt", "Text Files (*.txt);;All Files (*)"
        )
        if not path:
            return
        try:
            Path(path).write_text(text, encoding="utf-8")
            self._winrs_status.setText(f"Saved output to {Path(path).name}.")
            set_role(self._winrs_status, "statusSuccess")
        except OSError as exc:
            self._winrs_status.setText(f"Save failed: {exc}")
            set_role(self._winrs_status, "statusError")

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    @staticmethod
    def _copy_text(text: str, status_label: QLabel, message: str = "Copied to clipboard.") -> None:
        if not text:
            status_label.setText("Nothing to copy.")
            set_role(status_label, "statusWarning")
            return
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(text)
        status_label.setText(message)
        set_role(status_label, "statusSuccess")
