# src/modules/remote_tools/remote_module.py
"""Remote Tools module — Exposure toggles & hardening, Active Sessions & 3rd-Party Apps,
RDP Pro launcher, SSH/WinRS/Reachability Probe, LAN Discovery Pro, and Wake-on-LAN Pro.
"""
from __future__ import annotations

import logging
from typing import List, Optional

from PyQt6 import sip
from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.semantic_colors import chrome, semantic
from core.table_ui import set_role
from core.worker import Worker
from modules.remote_tools import remote_actions as ract
from modules.remote_tools import remote_audit as ra
from modules.remote_tools.lan_discovery_tab import LanDiscoveryTab
from modules.remote_tools.rdp_pro_tab import RdpProTab
from modules.remote_tools.sessions_tab import SessionsAuditTab
from modules.remote_tools.ssh_shell_tab import SshShellTab
from modules.remote_tools.wol_pro_tab import WolProTab
from ui.empty_state import EmptyState
from ui.help.network_overview import add_glance, unreadable
from ui.help.network_text import INTRO
from ui.help.network_ui import explain_tabs, item_help
from ui.module_intro import module_intro
from ui.table_style import apply_table_style

logger = logging.getLogger(__name__)


def _set_prop(widget: QWidget, name: str, value: str) -> None:
    if widget.property(name) == value:
        return
    widget.setProperty(name, value)
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)


def _feature_key(feature_name: str) -> str:
    low = feature_name.lower()
    if "remote desktop" in low or low == "rdp":
        return "rdp"
    if "assistance" in low:
        return "assist"
    if "ssh" in low:
        return "ssh"
    if "winrm" in low:
        return "winrm"
    return ""


class _RdpUsersDialog(QDialog):
    """Manage local 'Remote Desktop Users' group members."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Remote Desktop Users")
        self.resize(420, 340)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        self._status = QLabel("Local accounts permitted to connect over RDP (Administrators always have access).")
        self._status.setWordWrap(True)
        set_role(self._status, "muted")
        lay.addWidget(self._status)

        self._list = QListWidget()
        lay.addWidget(self._list, 1)

        add_row = QHBoxLayout()
        self._user_edit = QLineEdit()
        self._user_edit.setPlaceholderText("Local username to add…")
        add_btn = QPushButton("Add")
        add_btn.setObjectName("secPrimaryBtn")
        add_btn.clicked.connect(self._on_add)
        rem_btn = QPushButton("Remove Selected")
        rem_btn.clicked.connect(self._on_remove)
        add_row.addWidget(self._user_edit, 1)
        add_row.addWidget(add_btn)
        add_row.addWidget(rem_btn)
        lay.addLayout(add_row)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        close_row.addWidget(close_btn)
        lay.addLayout(close_row)

        self._reload()

    def _reload(self) -> None:
        self._list.clear()
        ok, users, msg = ract.list_rdp_users()
        if ok:
            for u in users:
                self._list.addItem(u)
            self._status.setText(
                f"{len(users)} user(s) in Remote Desktop Users."
                if users else "No extra users listed (Administrators only)."
            )
            set_role(self._status, "muted")
        else:
            self._status.setText(f"Could not read group: {msg}")
            set_role(self._status, "statusWarning")

    def _on_add(self) -> None:
        user = self._user_edit.text().strip()
        if not user:
            return
        res = ract.add_rdp_user(user)
        self._status.setText(res.message)
        set_role(self._status, "statusSuccess" if res.ok else "statusError")
        if res.ok:
            self._user_edit.clear()
            self._reload()

    def _on_remove(self) -> None:
        item = self._list.currentItem()
        if item is None:
            return
        res = ract.remove_rdp_user(item.text())
        self._status.setText(res.message)
        set_role(self._status, "statusSuccess" if res.ok else "statusError")
        if res.ok:
            self._reload()


class RemoteToolsModule(BaseModule):
    name = "Remote Tools"
    icon = "🚀"
    description = (
        "Remote-access Exposure toggles & hardening, Active Sessions & 3rd-Party Apps, "
        "RDP Pro, SSH/WinRS/Probe, LAN Discovery Pro, and Wake-on-LAN Pro."
    )
    requires_admin = False
    group = ModuleGroup.TOOLS

    def __init__(self):
        super().__init__()
        self._history: List[str] = []
        self._widget: Optional[QWidget] = None
        self._tabs: Optional[QTabWidget] = None
        self._sessions_tab: Optional[SessionsAuditTab] = None
        self._rdp_tab: Optional[RdpProTab] = None
        self._ssh_tab: Optional[SshShellTab] = None
        self._lan_tab: Optional[LanDiscoveryTab] = None
        self._wol_tab: Optional[WolProTab] = None
        self._last_bindings: dict = {}
        self._last_lockout: dict = {}

    def create_widget(self) -> QWidget:
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)
        layout.addWidget(module_intro(INTRO["remote"]))

        self._tabs = QTabWidget()
        self._tabs.addTab(self._build_exposure_tab(), "🔒 Exposure")

        self._sessions_tab = SessionsAuditTab()
        self._tabs.addTab(self._sessions_tab, "👥 Sessions & Apps")

        self._rdp_tab = RdpProTab()
        self._tabs.addTab(self._rdp_tab, "🖥️ RDP Pro")

        self._ssh_tab = SshShellTab()
        self._tabs.addTab(self._ssh_tab, "💻 SSH & Shell")

        self._lan_tab = LanDiscoveryTab()
        self._tabs.addTab(self._lan_tab, "📡 LAN Discovery")

        self._wol_tab = WolProTab()
        self._tabs.addTab(self._wol_tab, "⚡ Wake-on-LAN")

        # Cross-tab handoffs
        self._lan_tab.rdp_requested.connect(self._handoff_rdp)
        self._lan_tab.ssh_requested.connect(self._handoff_ssh)
        self._lan_tab.wol_save_requested.connect(self._handoff_wol_save)
        self._lan_tab.wol_wake_requested.connect(self._handoff_wol_wake)
        self._wol_tab.connect_rdp_requested.connect(self._handoff_rdp)
        self._wol_tab.connect_ssh_requested.connect(self._handoff_ssh)

        self._tabs.currentChanged.connect(self._on_tab_changed)
        layout.addWidget(self._tabs, 1)
        explain_tabs(self._tabs, "remote")
        from ui.help import pane_help
        from modules.remote_tools import help_text as remote_help
        pane_help.apply(root, None, remote_help.CONTROLS, remote_help.HEADERS,
                        remote_help.FIELDS, remote_help.TABS)

        self._widget = root
        return root

    def _on_tab_changed(self, index: int) -> None:
        if self._tabs is None:
            return
        w = self._tabs.widget(index)
        if w is self._sessions_tab and self._sessions_tab is not None and not self._sessions_tab.loaded:
            self._sessions_tab.load()

    def _handoff_rdp(self, host: str) -> None:
        if self._rdp_tab is not None and self._tabs is not None:
            self._rdp_tab.set_host(host)
            self._tabs.setCurrentWidget(self._rdp_tab)

    def _handoff_ssh(self, host: str) -> None:
        if self._ssh_tab is not None and self._tabs is not None:
            self._ssh_tab.set_host(host)
            self._tabs.setCurrentWidget(self._ssh_tab)

    def _handoff_wol_save(self, name: str, mac: str, ip: str) -> None:
        if self._wol_tab is not None and self._tabs is not None:
            self._wol_tab.add_device_from_lan(name, mac, ip)
            self._tabs.setCurrentWidget(self._wol_tab)

    def _handoff_wol_wake(self, mac: str, ip: str) -> None:
        if self._wol_tab is not None and self._tabs is not None:
            self._tabs.setCurrentWidget(self._wol_tab)
            self._wol_tab.quick_wake(mac, ip)

    # ------------------------------------------------------------------
    # Exposure tab (audit + direct On/Off toggles + hardening)
    # ------------------------------------------------------------------

    def _build_exposure_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(2, 6, 2, 4)
        layout.setSpacing(8)

        self._glance = add_glance(layout, [
            ("on", "Features on", "warning", "Remote-access features Windows reports as on. This is configuration, not an external reachability test."),
            ("off", "Features off", "ok", "Remote-access features Windows positively reports as off."),
            ("unknown", "Could not read", "warning", "Features whose state could not be read. These are never counted as off."),
            ("attention", "Need attention", "danger", "Features carrying high or medium severity exposure findings."),
        ])

        # Action toolbar
        bar_frame = QFrame()
        bar_frame.setObjectName("secCategoryBar")
        bar_frame.setFrameShape(QFrame.Shape.NoFrame)
        top = QHBoxLayout(bar_frame)
        top.setContentsMargins(12, 7, 12, 7)
        top.setSpacing(8)

        self._exp_refresh = QPushButton("Refresh")
        self._exp_refresh.setObjectName("secPrimaryBtn")
        self._exp_refresh.clicked.connect(self._load_exposure)

        self._btn_harden_rdp = QPushButton("Harden RDP")
        self._btn_harden_rdp.setToolTip("Enforce NLA, TLS Security Layer, High encryption, and encrypted-only Remote Assistance tickets.")
        self._btn_harden_rdp.clicked.connect(self._on_harden_rdp)

        self._btn_lockdown = QPushButton("Lockdown All")
        self._btn_lockdown.setToolTip("Disable RDP, Remote Assistance, OpenSSH Server, and WinRM plus their inbound firewall rules.")
        self._btn_lockdown.clicked.connect(self._on_lockdown_all)

        self._btn_export = QPushButton("Export Report…")
        export_menu = QMenu(self._btn_export)
        export_menu.addAction("Export JSON…").triggered.connect(lambda: self._on_export_report("json"))
        export_menu.addAction("Export Markdown…").triggered.connect(lambda: self._on_export_report("markdown"))
        self._btn_export.setMenu(export_menu)

        self._exp_jump = QPushButton("Open related page")
        self._exp_jump.setEnabled(False)
        self._exp_jump.clicked.connect(self._jump_selected)

        self._exp_details = QPushButton("Show table")
        self._exp_details.setCheckable(True)
        self._exp_details.setEnabled(False)
        self._exp_details.setToolTip("Switch between feature cards and the detailed exposure table. Select a table row to open its related page.")
        self._exp_details.toggled.connect(self._toggle_exposure_details)

        self._exp_status = QLabel("")
        set_role(self._exp_status, "muted")

        top.addWidget(self._exp_refresh)
        top.addWidget(self._btn_harden_rdp)
        top.addWidget(self._btn_lockdown)
        top.addWidget(self._btn_export)
        top.addWidget(self._exp_jump)
        top.addWidget(self._exp_details)
        top.addWidget(self._exp_status, 1)
        layout.addWidget(bar_frame)

        # Bindings & Lockout Policy strip
        self._audit_strip = QFrame()
        self._audit_strip.setObjectName("secInfoStrip")
        self._audit_strip.setFrameShape(QFrame.Shape.NoFrame)
        strip_lay = QHBoxLayout(self._audit_strip)
        strip_lay.setContentsMargins(12, 6, 12, 6)
        self._audit_strip_label = QLabel("")
        self._audit_strip_label.setWordWrap(True)
        set_role(self._audit_strip_label, "statusInfo")
        strip_lay.addWidget(self._audit_strip_label)
        self._audit_strip.hide()
        layout.addWidget(self._audit_strip)

        self._exp_empty = EmptyState("shield", "Remote access", "Reading local remote-access settings.",
                                     variant="loading")
        layout.addWidget(self._exp_empty)

        self._feature_area = QScrollArea()
        self._feature_area.setWidgetResizable(True)
        self._feature_area.setFrameShape(QFrame.Shape.NoFrame)
        self._feature_area.setToolTip("Local remote-access features, toggles, and measured exposure findings.")
        self._feature_page = QWidget()
        self._feature_grid = QGridLayout(self._feature_page)
        self._feature_grid.setContentsMargins(2, 4, 6, 10)
        self._feature_grid.setHorizontalSpacing(12)
        self._feature_grid.setVerticalSpacing(12)
        self._feature_grid.setColumnStretch(0, 1)
        self._feature_grid.setColumnStretch(1, 1)
        self._feature_area.setWidget(self._feature_page)
        layout.addWidget(self._feature_area, 1)
        self._feature_area.hide()
        self._feature_cards: list = []

        self._exp_table = QTableWidget(0, 4)
        self._exp_table.setHorizontalHeaderLabels(["Feature", "Status", "Details", "Findings"])
        self._exp_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._exp_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._exp_table.verticalHeader().setVisible(False)
        hh = self._exp_table.horizontalHeader()
        for c in range(4):
            hh.setSectionResizeMode(c, QHeaderView.ResizeMode.Interactive)
        self._exp_table.setColumnWidth(0, 180)
        self._exp_table.setColumnWidth(1, 90)
        self._exp_table.setColumnWidth(2, 280)
        self._exp_table.setColumnWidth(3, 280)
        self._exp_table.itemSelectionChanged.connect(self._exp_selection)
        apply_table_style(self._exp_table)
        self._exp_table.hide()
        layout.addWidget(self._exp_table, 1)

        self._exp_rows: list = []
        self._exp_loaded = False
        return w

    def _toggle_exposure_details(self, checked: bool) -> None:
        self._exp_table.setVisible(checked)
        self._feature_area.setVisible(not checked and bool(self._exp_rows))
        self._exp_details.setText("Show cards" if checked else "Show table")

    def _load_exposure(self) -> None:
        self._exp_refresh.setEnabled(False)
        self._exp_status.setText("Reading remote-access settings…")
        unreadable(self._glance, "Reading remote-access settings")

        def job(_w):
            state = ra.gather()
            rows = ra.evaluate(state)
            lockout = ract.check_lockout_policy()
            rdp_port = state.rdp_port or 3389
            bindings = ract.check_listener_bindings(ports=tuple(dict.fromkeys((rdp_port, 22, 5985, 5986))))
            return rows, lockout, bindings

        w = Worker(job)
        w.signals.result.connect(self._on_exposure_bundle)
        w.signals.error.connect(self._on_exposure_error)
        w.signals.cancelled.connect(self._exposure_cancelled)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_exposure_bundle(self, bundle) -> None:
        if self._widget is None or sip.isdeleted(self._widget):
            return
        rows, lockout, bindings = bundle
        self._last_lockout = lockout or {}
        self._last_bindings = bindings or {}
        self._on_exposure(rows)
        self._update_audit_strip(rows)

    def _update_audit_strip(self, rows) -> None:
        notes = []
        exposed_ports = [
            f"{p} ({', '.join(addrs)})"
            for p, addrs in self._last_bindings.items()
            if addrs and ract.is_exposed_all_interfaces(addrs)
        ]
        if exposed_ports:
            notes.append("All-interface listeners: " + ", ".join(exposed_ports))
        rdp_on = any(_feature_key(r.feature) == "rdp" and r.status == "On" for r in rows)
        threshold = self._last_lockout.get("threshold")
        if rdp_on and threshold == 0:
            notes.append("Account Lockout Threshold is 0 (no brute-force lockout protection while RDP is enabled).")
        elif self._last_lockout.get("warning") and rdp_on:
            notes.append(self._last_lockout["warning"])

        if notes:
            self._audit_strip_label.setText("  •  ".join(notes))
            set_role(self._audit_strip_label, "statusWarning" if (rdp_on and threshold == 0) else "statusInfo")
            self._audit_strip.show()
        else:
            self._audit_strip.hide()

    def _exposure_cancelled(self) -> None:
        if self._widget is None or sip.isdeleted(self._widget):
            return
        self._exp_refresh.setEnabled(True)
        self._exp_loaded = False
        unreadable(self._glance, "Read cancelled; refresh to try again")
        self._exp_status.setText("Read cancelled")

    def _on_exposure_error(self, err: str) -> None:
        if self._widget is None or sip.isdeleted(self._widget):
            return
        self._exp_refresh.setEnabled(True)
        self._exp_status.setText("Could not read remote-access state: %s" % err)
        unreadable(self._glance, str(err))
        self._feature_area.hide()
        self._exp_table.hide()
        self._exp_details.setEnabled(False)
        self._exp_empty.set_variant("error", reason=str(err))
        self._exp_empty.show()

    def _on_exposure(self, rows) -> None:
        if self._widget is None or sip.isdeleted(self._widget):
            return
        self._exp_refresh.setEnabled(True)
        self._exp_rows = rows
        self._show_feature_cards(rows)
        self._exp_table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            status_text = "▶ On" if r.status == "On" else ("⛔ Off" if r.status == "Off" else r.status)
            cells = [r.feature, status_text, r.summary, " ".join(r.findings)]
            for c, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                if c == 1:
                    if r.status == "On":
                        item.setForeground(QColor(semantic("warning" if r.severity in ("high", "medium") else "info")))
                    elif r.status == "Off":
                        item.setForeground(QColor(semantic("success")))
                    else:
                        item.setForeground(QColor(chrome("text_muted")))
                elif r.severity in ("high", "medium"):
                    item.setForeground(QColor(semantic("error" if r.severity == "high" else "warning")))
                self._exp_table.setItem(i, c, item_help(item, self._exp_table, c))
        n = sum(1 for r in rows if r.status == "On")
        self._exp_status.setText("%d of %d remote-access features are on." % (n, len(rows)))

    def _build_exposure_card(self, index: int, row: ra.Row) -> QFrame:
        card = QFrame()
        card.setObjectName("secControlCard")
        card.setFrameShape(QFrame.Shape.NoFrame)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        state_prop = (
            "warning" if row.severity in ("high", "medium")
            else ("success" if row.status == "Off" else "info")
        )
        _set_prop(card, "state", state_prop)

        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(8)

        # Header row: title + status pill
        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        title = QLabel(row.feature)
        title.setObjectName("secCardTitle")
        hdr.addWidget(title, 1)

        pill = QLabel(row.status)
        pill.setObjectName("secStatusPill")
        pill_sev = (
            "red" if row.severity == "high"
            else "amber" if row.severity == "medium"
            else "green" if row.status == "Off"
            else "blue"
        )
        _set_prop(pill, "severity", pill_sev)
        hdr.addWidget(pill)
        lay.addLayout(hdr)

        # Divider
        div = QFrame()
        div.setObjectName("secCardDivider")
        div.setFrameShape(QFrame.Shape.NoFrame)
        lay.addWidget(div)

        # Summary & findings
        summary = QLabel(row.summary)
        summary.setObjectName("controlDescription")
        summary.setWordWrap(True)
        lay.addWidget(summary)

        if row.findings:
            find_lbl = QLabel("\n".join(f"• {f}" for f in row.findings))
            find_lbl.setWordWrap(True)
            set_role(find_lbl, "statusError" if row.severity == "high" else "statusWarning")
            lay.addWidget(find_lbl)

        lay.addStretch(1)

        # Action row: direct On/Off toggle + feature-specific actions
        actions = QHBoxLayout()
        actions.setSpacing(6)
        fkey = _feature_key(row.feature)
        not_installed = "not installed" in row.summary.lower()

        if fkey:
            if fkey == "ssh" and not_installed:
                inst_btn = QPushButton("Install OpenSSH")
                inst_btn.setObjectName("compactBtn")
                inst_btn.clicked.connect(self._on_install_openssh)
                actions.addWidget(inst_btn)
            else:
                turn_on = row.status != "On"
                tog_btn = QPushButton("Turn On" if turn_on else "Turn Off")
                tog_btn.setObjectName("secPrimaryBtn" if turn_on else "compactBtn")
                tog_btn.clicked.connect(lambda _=False, k=fkey, en=turn_on: self._on_toggle_feature(k, en))
                actions.addWidget(tog_btn)

            if fkey == "rdp":
                port_btn = QPushButton("Port…")
                port_btn.setObjectName("compactBtn")
                port_btn.setToolTip("Change RDP listening port and update Windows Firewall.")
                port_btn.clicked.connect(self._on_change_rdp_port)
                actions.addWidget(port_btn)

                users_btn = QPushButton("Users…")
                users_btn.setObjectName("compactBtn")
                users_btn.setToolTip("Manage local Remote Desktop Users group.")
                users_btn.clicked.connect(self._on_manage_rdp_users)
                actions.addWidget(users_btn)
            elif fkey == "winrm":
                th_btn = QPushButton("TrustedHosts…")
                th_btn.setObjectName("compactBtn")
                th_btn.setToolTip("Edit WinRM TrustedHosts for workgroup remoting.")
                th_btn.clicked.connect(self._on_edit_trusted_hosts)
                actions.addWidget(th_btn)

            lan_btn = QPushButton("LAN-Only FW")
            lan_btn.setObjectName("compactBtn")
            lan_btn.setToolTip("Restrict inbound firewall rules for this feature to LocalSubnet.")
            lan_btn.clicked.connect(lambda _=False, k=fkey: self._on_restrict_lan(k))
            actions.addWidget(lan_btn)

        actions.addStretch(1)

        if row.jump:
            jump_btn = QPushButton("Open " + row.jump)
            jump_btn.setObjectName("compactBtn")
            jump_btn.setToolTip("Inspect related settings in " + row.jump + ".")
            jump_btn.clicked.connect(lambda _=False, i=index: self._open_feature(i))
            actions.addWidget(jump_btn)

        lay.addLayout(actions)
        return card

    def _show_feature_cards(self, rows) -> None:
        values = {
            "on": sum(r.status == "On" for r in rows),
            "off": sum(r.status == "Off" for r in rows),
            "unknown": sum(r.status == "Unknown" for r in rows),
            "attention": sum(r.severity in ("high", "medium") for r in rows),
        }
        for key, count in values.items():
            self._glance[key].set(count, "Features in this read")
        while self._feature_grid.count():
            item = self._feature_grid.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self._feature_cards = []
        for index, row in enumerate(rows):
            card = self._build_exposure_card(index, row)
            self._feature_grid.addWidget(card, index // 2, index % 2)
            self._feature_cards.append(card)
        self._feature_area.setVisible(bool(rows))
        self._exp_details.setEnabled(bool(rows))
        self._toggle_exposure_details(self._exp_details.isChecked())
        self._exp_empty.setVisible(not rows)
        self._exp_empty.set_variant("empty")

    # ------------------------------------------------------------------
    # Exposure actions (background workers)
    # ------------------------------------------------------------------

    def _run_remote_action(self, label: str, fn) -> None:
        self._exp_status.setText(f"{label}…")
        set_role(self._exp_status, "statusInfo")

        def job(_w):
            return fn()

        def on_done(res: ract.ActionResult):
            if self._widget is None or sip.isdeleted(self._widget):
                return
            self._exp_status.setText(res.message)
            set_role(self._exp_status, "statusSuccess" if res.ok else "statusError")
            self._load_exposure()

        def on_err(err):
            if self._widget is None or sip.isdeleted(self._widget):
                return
            self._exp_status.setText(f"{label} failed: {err}")
            set_role(self._exp_status, "statusError")

        w = Worker(job)
        w.signals.result.connect(on_done)
        w.signals.error.connect(on_err)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _backup(self):
        return getattr(self.app, "backup", None) if self.app is not None else None

    def _on_toggle_feature(self, key: str, enable: bool) -> None:
        verb = "Enabling" if enable else "Disabling"
        backup = self._backup()
        if key == "rdp":
            self._run_remote_action(f"{verb} Remote Desktop", lambda: ract.toggle_rdp(enable, backup=backup))
        elif key == "assist":
            self._run_remote_action(f"{verb} Remote Assistance", lambda: ract.toggle_remote_assistance(enable, backup=backup))
        elif key == "ssh":
            self._run_remote_action(f"{verb} OpenSSH Server", lambda: ract.toggle_openssh(enable, backup=backup))
        elif key == "winrm":
            self._run_remote_action(f"{verb} WinRM", lambda: ract.toggle_winrm(enable, backup=backup))

    def _on_install_openssh(self) -> None:
        reply = QMessageBox.question(
            self._widget,
            "Install OpenSSH Server",
            "Install Windows' built-in OpenSSH Server capability via DISM?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._run_remote_action("Installing OpenSSH Server", lambda: ract.install_openssh_server(backup=self._backup()))

    def _on_harden_rdp(self) -> None:
        self._run_remote_action("Hardening RDP settings", lambda: ract.harden_rdp(backup=self._backup()))

    def _on_lockdown_all(self) -> None:
        reply = QMessageBox.warning(
            self._widget,
            "Lockdown All Remote Access",
            "Disable Remote Desktop, Remote Assistance, OpenSSH Server, and WinRM "
            "plus their inbound firewall rules?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._run_remote_action("Locking down all remote access", lambda: ract.lockdown_all_remote(backup=self._backup()))

    def _on_restrict_lan(self, key: str) -> None:
        self._run_remote_action(
            f"Restricting {key.upper()} firewall rules to LAN",
            lambda: ract.restrict_firewall_lan_only(key, backup=self._backup()),
        )

    def _on_change_rdp_port(self) -> None:
        port, ok = QInputDialog.getInt(
            self._widget,
            "Change RDP Port",
            "New RDP TCP/UDP port (1024–65535):",
            3389,
            1024,
            65535,
        )
        if ok:
            self._run_remote_action(
                f"Changing RDP port to {port}",
                lambda: ract.change_rdp_port(port, backup=self._backup()),
            )

    def _on_manage_rdp_users(self) -> None:
        dlg = _RdpUsersDialog(self._widget)
        dlg.exec()
        self._load_exposure()

    def _on_edit_trusted_hosts(self) -> None:
        ok, current, _wild = ract.get_winrm_trusted_hosts()
        text, accepted = QInputDialog.getText(
            self._widget,
            "WinRM TrustedHosts",
            "Comma-separated hostnames or IPs (leave empty to clear; avoid '*'):",
            text=current if ok else "",
        )
        if accepted:
            if "*" in text:
                confirm = QMessageBox.warning(
                    self._widget,
                    "Wildcard TrustedHosts",
                    "Using '*' trusts ANY host for WinRM without mutual authentication. Continue?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                )
                if confirm != QMessageBox.StandardButton.Yes:
                    return
            self._run_remote_action(
                "Updating WinRM TrustedHosts",
                lambda: ract.set_winrm_trusted_hosts(text.strip(), backup=self._backup()),
            )

    def _on_export_report(self, fmt: str) -> None:
        ext = "json" if fmt == "json" else "md"
        flt = "JSON (*.json)" if fmt == "json" else "Markdown (*.md)"
        path, _ = QFileDialog.getSaveFileName(
            self._widget,
            "Export Remote Exposure Report",
            f"remote-exposure-report.{ext}",
            flt,
        )
        if not path:
            return
        try:
            content = ract.export_exposure_report(
                self._exp_rows,
                bindings=self._last_bindings,
                fmt=fmt,
            )
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
            self._exp_status.setText(f"Exported report to {path}")
            set_role(self._exp_status, "statusSuccess")
        except OSError as exc:
            self._exp_status.setText(f"Export failed: {exc}")
            set_role(self._exp_status, "statusError")

    def _open_feature(self, index: int) -> None:
        self._exp_table.selectRow(index)
        self._jump_selected()

    def _exp_selection(self) -> None:
        rows = self._exp_table.selectionModel().selectedRows() if self._exp_table.selectionModel() else []
        target = self._exp_rows[rows[0].row()].jump if rows and rows[0].row() < len(self._exp_rows) else ""
        self._exp_jump.setEnabled(bool(target))
        self._exp_jump.setText("Open %s" % target if target else "Open related page")

    def _jump_selected(self) -> None:
        rows = self._exp_table.selectionModel().selectedRows()
        if not rows or self.app is None:
            return
        target = self._exp_rows[rows[0].row()].jump
        if target:
            from core.events import NAV_REQUEST_MODULE, NavRequestData
            self.app.event_bus.publish(NAV_REQUEST_MODULE, NavRequestData(module_name=target))

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_activate(self) -> None:
        if self._widget is not None and not getattr(self, "_exp_loaded", True):
            self._exp_loaded = True
            self._load_exposure()
        if self.app is not None and getattr(self.app, "config", None) is not None:
            self._history = self.app.config.get("remote_tools.history", [])

    def _cancel_children(self) -> None:
        for child in (self._sessions_tab, self._rdp_tab, self._ssh_tab, self._lan_tab, self._wol_tab):
            if child is not None and hasattr(child, "cancel_all"):
                try:
                    child.cancel_all()
                except Exception:
                    logger.warning("_cancel_children: cancel_all() failed", exc_info=True)

    def on_deactivate(self) -> None:
        self.cancel_all_workers()
        self._cancel_children()

    def on_stop(self) -> None:
        self.cancel_all_workers()
        self._cancel_children()
