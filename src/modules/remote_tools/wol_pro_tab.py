"""Wake-on-LAN Pro UI tab: saved devices, magic packet sender, Wait-until-Online monitor,
local WoL readiness checker, and remote power actions."""
from __future__ import annotations

import logging
import time
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, QThreadPool, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.table_ui import fit_table, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.remote_tools import lan_discovery as ld
from modules.remote_tools import wol_manager as wm
from ui.table_style import apply_table_style

logger = logging.getLogger(__name__)

_COL_NAME = 0
_COL_MAC = 1
_COL_IP = 2
_COL_BCAST = 3
_COL_PORT = 4
_COL_AUTO = 5


class _AddDeviceDialog(QDialog):
    """Simple dialog to add a Wake-on-LAN bookmark."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Add Wake-on-LAN Device")
        lay = QVBoxLayout(self)
        form = QFormLayout()

        self._name = QLineEdit(self)
        self._name.setPlaceholderText("Gaming PC / Home NAS")
        self._mac = QLineEdit(self)
        self._mac.setPlaceholderText("AA:BB:CC:DD:EE:FF")
        self._ip = QLineEdit(self)
        self._ip.setPlaceholderText("192.168.1.50 (optional, used for Wait Online & Remote Power)")
        self._broadcast = QLineEdit(self)
        self._broadcast.setText("255.255.255.255")
        self._port = QComboBox(self)
        self._port.addItem("9 (Standard WoL)", 9)
        self._port.addItem("7 (Echo / Legacy WoL)", 7)
        self._auto = QComboBox(self)
        self._auto.addItem("None", "")
        self._auto.addItem("RDP", "rdp")
        self._auto.addItem("SSH", "ssh")

        form.addRow("Name:", self._name)
        form.addRow("MAC Address:", self._mac)
        form.addRow("IP Address:", self._ip)
        form.addRow("Broadcast:", self._broadcast)
        form.addRow("UDP Port:", self._port)
        form.addRow("Auto-Connect:", self._auto)
        lay.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel,
            self,
        )
        buttons.accepted.connect(self._validate_and_accept)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)

    def _validate_and_accept(self) -> None:
        try:
            wm.normalize_mac(self._mac.text())
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid MAC", str(exc))
            return
        self.accept()

    def build_device(self) -> wm.WolDevice:
        norm_mac = wm.normalize_mac(self._mac.text())
        return wm.WolDevice(
            name=self._name.text().strip() or norm_mac,
            mac=norm_mac,
            ip=self._ip.text().strip(),
            broadcast=self._broadcast.text().strip() or "255.255.255.255",
            port=int(self._port.currentData()),
            auto_connect=str(self._auto.currentData()),
        )


class WolProTab(QWidget):
    """Wake-on-LAN Pro tab with saved devices, Wait-until-Online monitor, and local readiness checks."""

    connect_rdp_requested = pyqtSignal(str)
    connect_ssh_requested = pyqtSignal(str)

    _monitor_status = pyqtSignal(str, str)       # message, role
    _monitor_online = pyqtSignal(str, str)       # ip, auto_connect

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._workers: List[Worker] = []
        self._monitor_worker: Optional[Worker] = None
        self._devices: List[wm.WolDevice] = wm.load_wol_devices()

        self._monitor_status.connect(self._set_monitor_status)
        self._monitor_online.connect(self._on_host_came_online)

        self._build_ui()
        self._refresh_interfaces()
        self._populate_table()
        self._check_readiness()

    # ------------------------------------------------------------------
    # UI construction (zero inline setStyleSheet calls)
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 6, 0, 0)
        root.setSpacing(8)

        # Saved devices toolbar
        bar = QFrame(self)
        bar.setObjectName("secCategoryBar")
        bar.setFrameShape(QFrame.Shape.NoFrame)
        bar_lay = QHBoxLayout(bar)
        bar_lay.setContentsMargins(12, 8, 12, 8)
        bar_lay.setSpacing(6)

        add_btn = QPushButton("Add", bar)
        add_btn.setObjectName("compactBtn")
        add_btn.clicked.connect(self._add_device_dialog)
        bar_lay.addWidget(add_btn)

        rm_btn = QPushButton("Remove", bar)
        rm_btn.setObjectName("compactBtn")
        rm_btn.clicked.connect(self._remove_selected)
        bar_lay.addWidget(rm_btn)

        wake_sel_btn = QPushButton("Wake Selected", bar)
        wake_sel_btn.setObjectName("secPrimaryBtn")
        wake_sel_btn.clicked.connect(self._wake_selected)
        bar_lay.addWidget(wake_sel_btn)

        wake_all_btn = QPushButton("Wake All", bar)
        wake_all_btn.setObjectName("compactBtn")
        wake_all_btn.clicked.connect(self._wake_all)
        bar_lay.addWidget(wake_all_btn)

        wake_wait_btn = QPushButton("Wake & Wait Online", bar)
        wake_wait_btn.setObjectName("compactBtn")
        wake_wait_btn.clicked.connect(lambda: self._wake_selected(wait_online=True, auto_connect=False))
        bar_lay.addWidget(wake_wait_btn)

        wake_auto_btn = QPushButton("Wake & Auto-Connect", bar)
        wake_auto_btn.setObjectName("compactBtn")
        wake_auto_btn.clicked.connect(lambda: self._wake_selected(wait_online=True, auto_connect=True))
        bar_lay.addWidget(wake_auto_btn)

        arp_btn = QPushButton("Import from ARP", bar)
        arp_btn.setObjectName("compactBtn")
        arp_btn.clicked.connect(self._import_from_arp)
        bar_lay.addWidget(arp_btn)

        bar_lay.addStretch(1)

        restart_btn = QPushButton("Remote Restart", bar)
        restart_btn.setObjectName("compactBtn")
        restart_btn.clicked.connect(lambda: self._remote_power("restart"))
        bar_lay.addWidget(restart_btn)

        shutdown_btn = QPushButton("Remote Shutdown", bar)
        shutdown_btn.setObjectName("compactBtn")
        shutdown_btn.clicked.connect(lambda: self._remote_power("shutdown"))
        bar_lay.addWidget(shutdown_btn)

        root.addWidget(bar)

        # Saved devices table
        self._table = QTableWidget(0, 6, self)
        self._table.setHorizontalHeaderLabels(["Name", "MAC", "IP", "Broadcast", "Port", "Auto-Connect"])
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._table.verticalHeader().setVisible(False)
        apply_table_style(self._table, numeric_columns=(_COL_PORT,))
        fit_table(
            self._table,
            stretch=(_COL_NAME,),
            content=(_COL_MAC, _COL_IP, _COL_BCAST, _COL_PORT, _COL_AUTO),
        )
        root.addWidget(self._table, 1)

        # Quick Send card
        quick_card = QFrame(self)
        quick_card.setObjectName("secPanelCard")
        quick_card.setFrameShape(QFrame.Shape.NoFrame)
        q_lay = QVBoxLayout(quick_card)
        q_lay.setContentsMargins(12, 10, 12, 10)
        q_lay.setSpacing(8)

        q_title = QLabel("Quick Send Magic Packet", quick_card)
        q_title.setObjectName("secCardTitle")
        q_lay.addWidget(q_title)

        q_row = QHBoxLayout()
        q_row.setSpacing(8)
        self._quick_mac = QLineEdit(quick_card)
        self._quick_mac.setPlaceholderText("MAC (AA:BB:CC:DD:EE:FF)")
        self._quick_bcast = QLineEdit(quick_card)
        self._quick_bcast.setText("255.255.255.255")
        self._quick_bcast.setPlaceholderText("Broadcast IP")
        self._quick_port = QComboBox(quick_card)
        self._quick_port.addItem("Port 9", 9)
        self._quick_port.addItem("Port 7", 7)
        self._iface_combo = QComboBox(quick_card)
        self._iface_combo.setMinimumWidth(180)
        self._quick_send_btn = QPushButton("Send Magic Packet", quick_card)
        self._quick_send_btn.setObjectName("secPrimaryBtn")
        self._quick_send_btn.clicked.connect(self._send_quick_packet)

        q_row.addWidget(QLabel("MAC:", quick_card))
        q_row.addWidget(self._quick_mac, 2)
        q_row.addWidget(QLabel("Broadcast:", quick_card))
        q_row.addWidget(self._quick_bcast, 1)
        q_row.addWidget(self._quick_port)
        q_row.addWidget(QLabel("Interface:", quick_card))
        q_row.addWidget(self._iface_combo, 1)
        q_row.addWidget(self._quick_send_btn)
        q_lay.addLayout(q_row)

        # Live Wait-until-Online status monitor strip
        mon_strip = QFrame(quick_card)
        mon_strip.setObjectName("secInfoStrip")
        mon_strip.setFrameShape(QFrame.Shape.NoFrame)
        mon_lay = QHBoxLayout(mon_strip)
        mon_lay.setContentsMargins(10, 6, 10, 6)
        self._monitor_label = QLabel("Ready to send Wake-on-LAN packets.", mon_strip)
        set_role(self._monitor_label, "statusInfo")
        self._monitor_label.setWordWrap(True)
        self._stop_monitor_btn = QPushButton("Stop Monitor", mon_strip)
        self._stop_monitor_btn.setObjectName("compactBtn")
        self._stop_monitor_btn.setEnabled(False)
        self._stop_monitor_btn.clicked.connect(self._stop_monitor)
        mon_lay.addWidget(self._monitor_label, 1)
        mon_lay.addWidget(self._stop_monitor_btn)
        q_lay.addWidget(mon_strip)

        root.addWidget(quick_card)

        # Local PC WoL Readiness panel
        ready_card = QFrame(self)
        ready_card.setObjectName("secPanelCard")
        ready_card.setFrameShape(QFrame.Shape.NoFrame)
        r_lay = QVBoxLayout(ready_card)
        r_lay.setContentsMargins(12, 10, 12, 10)
        r_lay.setSpacing(6)

        r_head = QHBoxLayout()
        r_title = QLabel("Local PC Wake-on-LAN Readiness", ready_card)
        r_title.setObjectName("secCardTitle")
        self._check_ready_btn = QPushButton("Re-check", ready_card)
        self._check_ready_btn.setObjectName("compactBtn")
        self._check_ready_btn.clicked.connect(self._check_readiness)
        self._fix_fast_btn = QPushButton("Disable Fast Startup", ready_card)
        self._fix_fast_btn.setObjectName("compactBtn")
        self._fix_fast_btn.setEnabled(False)
        self._fix_fast_btn.clicked.connect(self._fix_fast_startup)
        r_head.addWidget(r_title)
        r_head.addStretch(1)
        r_head.addWidget(self._check_ready_btn)
        r_head.addWidget(self._fix_fast_btn)
        r_lay.addLayout(r_head)

        self._fast_startup_label = QLabel("Checking Windows Fast Startup status...", ready_card)
        set_role(self._fast_startup_label, "muted")
        self._nic_wol_label = QLabel("Checking network adapter WoL properties...", ready_card)
        set_role(self._nic_wol_label, "muted")
        self._nic_wol_label.setWordWrap(True)
        r_lay.addWidget(self._fast_startup_label)
        r_lay.addWidget(self._nic_wol_label)

        root.addWidget(ready_card)

    # ------------------------------------------------------------------
    # Public integration API
    # ------------------------------------------------------------------

    def add_device_from_lan(self, name: str, mac: str, ip: str) -> None:
        """Add or update a bookmarked WoL device discovered by LAN Discovery."""
        try:
            norm_mac = wm.normalize_mac(mac)
        except ValueError as exc:
            self._set_monitor_status(f"Cannot bookmark device: {exc}", "statusError")
            return

        for dev in self._devices:
            if dev.mac.upper() == norm_mac:
                if name:
                    dev.name = name
                if ip:
                    dev.ip = ip
                wm.save_wol_devices(self._devices)
                self._populate_table()
                self._set_monitor_status(f"Updated WoL bookmark for {dev.name} ({norm_mac}).", "statusInfo")
                return

        self._devices.append(wm.WolDevice(name=name or ip or norm_mac, mac=norm_mac, ip=ip))
        wm.save_wol_devices(self._devices)
        self._populate_table()
        self._set_monitor_status(f"Saved {name or norm_mac} ({norm_mac}) to WoL bookmarks.", "statusSuccess")

    def quick_wake(self, mac: str, ip: str = "") -> None:
        """Send a magic packet to `mac` immediately and optionally monitor `ip` until online."""
        self._quick_mac.setText(mac)
        bcast = self._quick_bcast.text().strip() or "255.255.255.255"
        port = int(self._quick_port.currentData() or 9)
        source_ip = self._selected_source_ip()
        self._send_packets([(mac, bcast, port, source_ip)], wait_ip=ip, auto_connect="")

    def cancel_all(self) -> None:
        """Cancel all running background workers in this tab."""
        for w in self._workers:
            w.cancel()
        self._workers.clear()
        self._monitor_worker = None
        if widget_is_valid(self):
            self._stop_monitor_btn.setEnabled(False)

    # ------------------------------------------------------------------
    # Saved devices management
    # ------------------------------------------------------------------

    def _populate_table(self) -> None:
        self._table.setRowCount(len(self._devices))
        for row, dev in enumerate(self._devices):
            self._table.setItem(row, _COL_NAME, QTableWidgetItem(dev.name))
            self._table.setItem(row, _COL_MAC, QTableWidgetItem(dev.mac))
            self._table.setItem(row, _COL_IP, QTableWidgetItem(dev.ip or "—"))
            self._table.setItem(row, _COL_BCAST, QTableWidgetItem(dev.broadcast))
            self._table.setItem(row, _COL_PORT, QTableWidgetItem(str(dev.port)))
            self._table.setItem(row, _COL_AUTO, QTableWidgetItem(dev.auto_connect.upper() if dev.auto_connect else "—"))

    def _selected_device(self) -> Optional[wm.WolDevice]:
        rows = self._table.selectionModel().selectedRows() if self._table.selectionModel() else []
        if not rows:
            return None
        idx = rows[0].row()
        if 0 <= idx < len(self._devices):
            return self._devices[idx]
        return None

    def _add_device_dialog(self) -> None:
        dlg = _AddDeviceDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            dev = dlg.build_device()
            self._devices.append(dev)
            wm.save_wol_devices(self._devices)
            self._populate_table()
            self._set_monitor_status(f"Added device {dev.name} ({dev.mac}).", "statusSuccess")

    def _remove_selected(self) -> None:
        rows = self._table.selectionModel().selectedRows() if self._table.selectionModel() else []
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._devices):
            removed = self._devices.pop(idx)
            wm.save_wol_devices(self._devices)
            self._populate_table()
            self._set_monitor_status(f"Removed {removed.name}.", "statusInfo")

    def _import_from_arp(self) -> None:
        self._set_monitor_status("Reading local ARP cache...", "statusInfo")

        def _read(_w: Worker) -> Dict[str, str]:
            return ld.read_arp_table()

        w = Worker(_read)
        w.signals.result.connect(self._on_arp_imported)
        w.signals.error.connect(lambda err: self._set_monitor_status(f"ARP import failed: {err}", "statusError"))
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_arp_imported(self, arp: Dict[str, str]) -> None:
        if not widget_is_valid(self):
            return
        existing = {d.mac.upper() for d in self._devices}
        added = 0
        for ip, mac in arp.items():
            if mac.upper() in existing:
                continue
            vendor = ld.lookup_oui_vendor(mac)
            label = f"{vendor} ({ip})" if vendor else ip
            self._devices.append(wm.WolDevice(name=label, mac=mac, ip=ip))
            existing.add(mac.upper())
            added += 1
        if added:
            wm.save_wol_devices(self._devices)
            self._populate_table()
            self._set_monitor_status(f"Imported {added} device(s) from ARP cache.", "statusSuccess")
        else:
            self._set_monitor_status("No new devices found in ARP cache.", "statusInfo")

    # ------------------------------------------------------------------
    # Interfaces & Magic packet sending
    # ------------------------------------------------------------------

    def _refresh_interfaces(self) -> None:
        self._iface_combo.clear()
        self._iface_combo.addItem("Auto (Default Route)", None)
        for sub in ld.detect_local_subnets():
            self._iface_combo.addItem(f"{sub.interface} ({sub.ip})", sub.ip)

    def _selected_source_ip(self) -> Optional[str]:
        val = self._iface_combo.currentData()
        return str(val) if val else None

    def _send_quick_packet(self) -> None:
        mac = self._quick_mac.text().strip()
        bcast = self._quick_bcast.text().strip() or "255.255.255.255"
        port = int(self._quick_port.currentData() or 9)
        source_ip = self._selected_source_ip()
        self._send_packets([(mac, bcast, port, source_ip)], wait_ip="", auto_connect="")

    def _wake_selected(self, wait_online: bool = False, auto_connect: bool = False) -> None:
        dev = self._selected_device()
        if dev is None:
            self._set_monitor_status("Select a saved device first.", "statusWarning")
            return
        source_ip = self._selected_source_ip()
        wait_ip = dev.ip if wait_online else ""
        auto_mode = (dev.auto_connect or "rdp") if auto_connect else ""
        if wait_online and not wait_ip:
            self._set_monitor_status(
                f"Sending magic packet to {dev.name}, but no IP is configured to monitor.",
                "statusWarning",
            )
        self._send_packets([(dev.mac, dev.broadcast, dev.port, source_ip)], wait_ip=wait_ip, auto_connect=auto_mode)

    def _wake_all(self) -> None:
        if not self._devices:
            self._set_monitor_status("No saved devices to wake.", "statusWarning")
            return
        source_ip = self._selected_source_ip()
        targets = [(d.mac, d.broadcast, d.port, source_ip) for d in self._devices]
        self._send_packets(targets, wait_ip="", auto_connect="")

    def _send_packets(self, targets: List[tuple], wait_ip: str = "", auto_connect: str = "") -> None:
        def _send(_w: Worker) -> int:
            sent = 0
            for mac, bcast, port, src_ip in targets:
                wm.send_magic_packet(mac, broadcast=bcast, port=port, source_ip=src_ip)
                sent += 1
            return sent

        w = Worker(_send)
        w.signals.result.connect(lambda count: self._on_packets_sent(count, wait_ip, auto_connect))
        w.signals.error.connect(lambda err: self._set_monitor_status(f"Failed to send magic packet: {err}", "statusError"))
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_packets_sent(self, count: int, wait_ip: str, auto_connect: str) -> None:
        if not widget_is_valid(self):
            return
        if wait_ip:
            self._start_wait_online_monitor(wait_ip, auto_connect)
        else:
            self._set_monitor_status(f"Sent {count} Wake-on-LAN magic packet(s).", "statusSuccess")

    # ------------------------------------------------------------------
    # Wait-until-Online monitor (polls every 2s up to 60s)
    # ------------------------------------------------------------------

    def _stop_monitor(self) -> None:
        if self._monitor_worker is not None:
            retire([self._monitor_worker])  # keeps it alive until its own finished
            self._monitor_worker = None
        if widget_is_valid(self):
            self._stop_monitor_btn.setEnabled(False)
            self._set_monitor_status("Wait-until-Online monitor stopped.", "muted")

    def _start_wait_online_monitor(self, ip: str, auto_connect: str = "") -> None:
        if self._monitor_worker is not None:
            self._monitor_worker.cancel()
        self._stop_monitor_btn.setEnabled(True)
        self._set_monitor_status(f"Magic packet sent — waiting for {ip} to come online (up to 60s)...", "statusInfo")

        def _poll(worker: Worker) -> bool:
            deadline = time.monotonic() + 60.0
            attempt = 0
            while time.monotonic() < deadline and not worker.is_cancelled:
                attempt += 1
                res = ld.ping_with_metrics(ip, timeout_ms=500)
                if worker.is_cancelled:
                    return False
                if res.alive:
                    self._monitor_online.emit(ip, auto_connect)
                    return True
                remaining = max(0, int(deadline - time.monotonic()))
                self._monitor_status.emit(
                    f"Waiting for {ip} (attempt {attempt}, {remaining}s left)...",
                    "statusInfo",
                )
                # Sleep in short slices so cancellation is responsive
                for _ in range(10):
                    if worker.is_cancelled or time.monotonic() >= deadline:
                        return False
                    time.sleep(0.2)
            return False

        w = Worker(_poll)
        w.signals.result.connect(lambda ok, wk=w: self._on_monitor_finished(wk, ip, ok))
        w.signals.error.connect(lambda err, wk=w: self._on_monitor_error(wk, err))
        self._monitor_worker = w
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_host_came_online(self, ip: str, auto_connect: str) -> None:
        if not widget_is_valid(self):
            return
        self._stop_monitor_btn.setEnabled(False)
        if auto_connect == "rdp":
            self._set_monitor_status(f"{ip} is online! Launching RDP...", "statusSuccess")
            self.connect_rdp_requested.emit(ip)
        elif auto_connect == "ssh":
            self._set_monitor_status(f"{ip} is online! Launching SSH...", "statusSuccess")
            self.connect_ssh_requested.emit(ip)
        else:
            self._set_monitor_status(f"{ip} is online and responding to ping.", "statusSuccess")

    def _on_monitor_finished(self, worker: Worker, ip: str, ok: bool) -> None:
        if not widget_is_valid(self) or worker is not self._monitor_worker:
            return
        self._monitor_worker = None
        self._stop_monitor_btn.setEnabled(False)
        if not ok:
            self._set_monitor_status(f"Timed out after 60s waiting for {ip} to respond.", "statusWarning")

    def _on_monitor_error(self, worker: Worker, err: str) -> None:
        if not widget_is_valid(self) or worker is not self._monitor_worker:
            return
        self._monitor_worker = None
        self._stop_monitor_btn.setEnabled(False)
        self._set_monitor_status(f"Monitor error: {err}", "statusError")

    def _set_monitor_status(self, text: str, role: str) -> None:
        if not widget_is_valid(self):
            return
        self._monitor_label.setText(text)
        set_role(self._monitor_label, role)

    # ------------------------------------------------------------------
    # Remote power actions (Restart / Shutdown)
    # ------------------------------------------------------------------

    def _remote_power(self, action: str) -> None:
        dev = self._selected_device()
        if dev is None or not dev.ip:
            self._set_monitor_status("Select a saved device with an IP address for remote power actions.", "statusWarning")
            return
        reply = QMessageBox.question(
            self,
            f"Confirm Remote {action.title()}",
            f"Send remote {action} command to {dev.name} ({dev.ip}) via RPC?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self._set_monitor_status(f"Sending remote {action} to {dev.ip}...", "statusInfo")

        def _exec(_w: Worker):
            return wm.remote_power_action(dev.ip, action=action, method="rpc")

        w = Worker(_exec)
        w.signals.result.connect(self._on_remote_power_done)
        w.signals.error.connect(lambda err: self._set_monitor_status(f"Remote {action} error: {err}", "statusError"))
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_remote_power_done(self, outcome: tuple) -> None:
        if not widget_is_valid(self):
            return
        ok, msg = outcome
        self._set_monitor_status(msg, "statusSuccess" if ok else "statusError")

    # ------------------------------------------------------------------
    # Local PC WoL readiness panel
    # ------------------------------------------------------------------

    def _check_readiness(self) -> None:
        self._check_ready_btn.setEnabled(False)
        self._fast_startup_label.setText("Checking Windows Fast Startup...")
        set_role(self._fast_startup_label, "muted")

        w = Worker(lambda _w: wm.check_local_wol_readiness())
        w.signals.result.connect(self._on_readiness_checked)
        w.signals.error.connect(self._on_readiness_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_readiness_checked(self, report: wm.WolReadinessReport) -> None:
        if not widget_is_valid(self):
            return
        self._check_ready_btn.setEnabled(True)
        if report.fast_startup_enabled is True:
            self._fast_startup_label.setText("Fast Startup: Enabled (blocks Wake-on-LAN after shutdown)")
            set_role(self._fast_startup_label, "statusWarning")
            self._fix_fast_btn.setEnabled(True)
        elif report.fast_startup_enabled is False:
            self._fast_startup_label.setText("Fast Startup: Disabled (WoL-friendly)")
            set_role(self._fast_startup_label, "statusSuccess")
            self._fix_fast_btn.setEnabled(False)
        else:
            self._fast_startup_label.setText("Fast Startup: Could not read registry setting")
            set_role(self._fast_startup_label, "muted")
            self._fix_fast_btn.setEnabled(False)

        if report.nic_wol_settings:
            summary = "; ".join(
                f"{item['adapter']}: {item['property']} = {item['value']}"
                for item in report.nic_wol_settings[:4]
            )
            if len(report.nic_wol_settings) > 4:
                summary += f" (+{len(report.nic_wol_settings) - 4} more)"
            self._nic_wol_label.setText(f"NIC WoL settings: {summary}")
            set_role(self._nic_wol_label, "statusSuccess" if report.ready else "statusWarning")
        elif report.warnings:
            self._nic_wol_label.setText(" | ".join(report.warnings))
            set_role(self._nic_wol_label, "statusWarning")
        else:
            self._nic_wol_label.setText("No NIC Wake-on-LAN advanced properties reported.")
            set_role(self._nic_wol_label, "muted")

    def _on_readiness_error(self, err: str) -> None:
        if not widget_is_valid(self):
            return
        self._check_ready_btn.setEnabled(True)
        self._fast_startup_label.setText(f"Readiness check failed: {err}")
        set_role(self._fast_startup_label, "statusError")

    def _fix_fast_startup(self) -> None:
        self._fix_fast_btn.setEnabled(False)
        w = Worker(lambda _w: wm.disable_fast_startup())
        w.signals.result.connect(self._on_fast_startup_fixed)
        w.signals.error.connect(lambda err: self._set_monitor_status(f"Fix failed: {err}", "statusError"))
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_fast_startup_fixed(self, outcome: tuple) -> None:
        if not widget_is_valid(self):
            return
        ok, msg = outcome
        self._set_monitor_status(msg, "statusSuccess" if ok else "statusError")
        if ok:
            self._check_readiness()
        else:
            self._fix_fast_btn.setEnabled(True)
