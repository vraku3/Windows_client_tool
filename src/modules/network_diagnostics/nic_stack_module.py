"""NIC & Stack Pro UI module.

Thin PyQt6 UI over `modules.network_diagnostics.nic_stack`.
Uses QSS object names and `core.table_ui.set_role` exclusively (zero inline setStyleSheet).
"""
from __future__ import annotations

import logging
import os
import tempfile
from typing import Any, Callable, Dict, List, Optional

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.table_ui import NumericSortItem, centered_item, fit_last, fit_table, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker
from modules.network_diagnostics import nic_stack

logger = logging.getLogger(__name__)


_INTRO = ("Look under the network stack: adapter errors and drops, driver tuning, TCP global settings, a "
          "packet capture with Windows' own pktmon, proxies, WSL2 subnet clashes, a TLS certificate check "
          "and a subnet calculator. Reading changes nothing; the buttons marked Admin, Set Private/Public, "
          "Apply Metric, Renew DHCP, Flush ARP and Clear All Proxies change Windows settings.")
_TABS = {
    "NIC & TCP Stack": "Adapter counters, network profile, interface metric, driver presets and TCP global settings.",
    "Packet Capture (pktmon)": "Capture packets with Windows' built-in pktmon and convert them to PCAPNG for Wireshark.",
    "Proxy, WSL2 & TLS": "Every proxy layer, WSL2/Hyper-V subnet clashes and a server's TLS certificate.",
    "Subnet Calculator": "Work out network, broadcast, mask and host range for an IPv4 or IPv6 CIDR. Changes nothing.",
}
_CONTROLS = {
    "Refresh NIC & TCP": "Read adapter counters and TCP global settings again. Changes nothing.",
    "Flush ARP Cache": "Empty the IP-to-MAC address cache (netsh interface ip delete arpcache). Windows relearns it at once.",
    "Renew DHCP": "Ask the DHCP server for a fresh address lease on every DHCP adapter (ipconfig /renew). The connection may pause briefly.",
    "Set Private": "Mark the adapter's network as Private: trusted, so file sharing and discovery rules apply. Administrator rights are required.",
    "Set Public": "Mark the adapter's network as Public: untrusted, the stricter firewall profile. Administrator rights are required.",
    "Apply Metric": "Set the adapter's IPv4 interface metric. Lower wins when several adapters can reach the same place. Administrator rights are required.",
    "Apply Preset (Admin)": "Write the preset's advanced driver properties to the adapter. Asks first; the old values are not saved.",
    "Read Advanced Properties": "List the adapter driver's advanced properties and current values. Changes nothing.",
    "Apply TCP Setting (Admin)": "Set one TCP global parameter with netsh int tcp set global. Applies to every connection; set the old value to go back.",
    "Start Capture": "Start pktmon capturing packets (128 bytes each) to the ETL file, filtered by the address and port if set. Administrator rights are required.",
    "Stop & Convert to PCAPNG": "Stop pktmon and convert the capture to a PCAPNG file that Wireshark opens.",
    "Read Drop Counters": "Show where Windows dropped packets, per component (pktmon counters --drop-only).",
    "Browse": "Choose where the file is written.",
    "Inspect Proxies": "Read the WinINET (user), WinHTTP (system) and environment-variable proxies. Changes nothing.",
    "Clear All Proxies": "Remove the user proxy, reset the WinHTTP proxy and clear proxy environment variables. Asks first.",
    "Inspect TLS": "Connect to the host over TLS and show the certificate, issuer, expiry and protocol. Sends nothing else.",
    "e.g. google.com or github.com": "Server to check.",
    "Calculate": "Work out the subnet for the CIDR.",
}
_FIELDS = {
    "_adapter_combo": "Adapter the profile, metric and preset buttons act on.",
    "_metric_spin": "Interface metric to set (1-9999).",
    "_preset_combo": "Driver tuning preset; the box below lists exactly what it sets.",
    "_tcp_key_combo": "TCP global parameter to change.",
    "_tcp_val_combo": "Value to set it to.",
    "_ip_edit": "Capture only traffic to or from this address or subnet. Empty captures every address.",
    "_port_spin": "Capture only this port. 0 captures every port.",
    "_etl_edit": "Raw capture file pktmon writes.",
    "_pcap_edit": "PCAPNG file the capture is converted to.",
    "_tls_host": "Server to check.",
    "_tls_port": "TLS port, normally 443.",
    "_cidr_edit": "Network in CIDR form, e.g. 192.168.1.0/24.",
}
_HEADERS = {
    "Adapter": "Network adapter.",
    "State": "Up or down.",
    "Speed": "Negotiated link speed.",
    "MTU": "Largest packet the adapter sends.",
    "Rx/Tx Errors": "Receive and send errors since the adapter started. Rising numbers point at a cable or driver.",
    "Rx/Tx Drops": "Packets discarded on receive and send.",
    "Cable Check": "What the counters suggest about the link.",
    "Display Name": "Driver property name.",
    "Value": "Current value.",
    "Registry Keyword": "The property's registry keyword, used to set it.",
    "Parameter": "TCP global parameter.",
    "Active Value": "Value Windows uses now.",
    "Layer": "Proxy layer: WinINET (user apps), WinHTTP (services) or environment variables.",
    "Setting": "Proxy setting.",
    "Virtual Adapter": "WSL2 or Hyper-V virtual adapter.",
    "Virtual Subnet": "Its subnet.",
    "Physical Adapter": "Real adapter it may clash with.",
    "Physical Subnet": "Real adapter's subnet.",
    "Recommendation": "What to do if the two overlap.",
    "Field": "Calculated property.",
}


def _make_kpi_tile(label_text: str, initial_value: str = "—") -> tuple[QFrame, QLabel]:
    tile = QFrame()
    tile.setObjectName("secKpiTile")
    lay = QVBoxLayout(tile)
    lay.setContentsMargins(10, 8, 10, 8)
    lay.setSpacing(2)
    lbl = QLabel(label_text)
    lbl.setObjectName("secKpiLabel")
    val = QLabel(initial_value)
    val.setObjectName("secKpiValue")
    lay.addWidget(lbl)
    lay.addWidget(val)
    return tile, val


def _make_card(title: str) -> tuple[QFrame, QVBoxLayout]:
    card = QFrame()
    card.setObjectName("secPanelCard")
    lay = QVBoxLayout(card)
    lay.setContentsMargins(12, 10, 12, 10)
    lay.setSpacing(8)
    hdr = QLabel(title)
    hdr.setObjectName("secCardTitle")
    lay.addWidget(hdr)
    return card, lay


def _make_table(headers: List[str], stretch_cols: tuple[int, ...] = ()) -> QTableWidget:
    tbl = QTableWidget(0, len(headers))
    tbl.setHorizontalHeaderLabels(headers)
    tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    tbl.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    tbl.verticalHeader().setVisible(False)
    tbl.setAlternatingRowColors(True)
    if stretch_cols:
        fit_table(tbl, stretch=stretch_cols)
    else:
        fit_last(tbl)
    return tbl


def _wrap_scroll(inner: QWidget) -> QScrollArea:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setWidget(inner)
    return scroll


# ---------------------------------------------------------------------------
# Tab 1: NIC & TCP Stack
# ---------------------------------------------------------------------------
class _NicTcpTab(QWidget):
    def __init__(self, module: "NicStackModule") -> None:
        super().__init__()
        self._module = module
        self._nics: List[dict] = []
        self._build()

    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        content = QWidget()
        lay = QVBoxLayout(content)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(10)

        # KPI Strip
        kpi_bar = QFrame()
        kpi_bar.setObjectName("secCategoryBar")
        kpi_lay = QHBoxLayout(kpi_bar)
        kpi_lay.setContentsMargins(6, 6, 6, 6)
        kpi_lay.setSpacing(8)
        t1, self._kpi_active = _make_kpi_tile("Active NICs")
        t2, self._kpi_cable = _make_kpi_tile("100 Mbps Warnings")
        t3, self._kpi_errors = _make_kpi_tile("Errors / Drops")
        t4, self._kpi_autotune = _make_kpi_tile("TCP Auto-Tuning")
        for tile in (t1, t2, t3, t4):
            kpi_lay.addWidget(tile, 1)
        lay.addWidget(kpi_bar)

        # NIC Stats & Quick Actions Card
        nic_card, nic_lay = _make_card("Network Interfaces & Error Counters")
        top_row = QHBoxLayout()
        self._refresh_btn = QPushButton("Refresh NIC & TCP")
        self._refresh_btn.setObjectName("secPrimaryBtn")
        self._refresh_btn.clicked.connect(self.refresh)
        self._arp_btn = QPushButton("Flush ARP Cache")
        self._arp_btn.setObjectName("compactBtn")
        self._arp_btn.clicked.connect(self._flush_arp)
        self._dhcp_btn = QPushButton("Renew DHCP")
        self._dhcp_btn.setObjectName("compactBtn")
        self._dhcp_btn.clicked.connect(self._dhcp_renew)
        self._nic_status = QLabel("Ready")
        set_role(self._nic_status, "muted")
        top_row.addWidget(self._refresh_btn)
        top_row.addWidget(self._arp_btn)
        top_row.addWidget(self._dhcp_btn)
        top_row.addWidget(self._nic_status, 1)
        nic_lay.addLayout(top_row)

        self._nic_table = _make_table(
            ["Adapter", "State", "Speed", "MTU", "Rx/Tx Errors", "Rx/Tx Drops", "Cable Check"],
            stretch_cols=(0, 6),
        )
        self._nic_table.setMinimumHeight(150)
        nic_lay.addWidget(self._nic_table)

        # Adapter Profile & Metric controls
        ctrl_row = QHBoxLayout()
        ctrl_row.addWidget(QLabel("Adapter:"))
        self._adapter_combo = QComboBox()
        self._adapter_combo.setMinimumWidth(180)
        ctrl_row.addWidget(self._adapter_combo)

        self._profile_priv_btn = QPushButton("Set Private")
        self._profile_priv_btn.setObjectName("compactBtn")
        self._profile_priv_btn.clicked.connect(lambda: self._set_profile("Private"))
        self._profile_pub_btn = QPushButton("Set Public")
        self._profile_pub_btn.setObjectName("compactBtn")
        self._profile_pub_btn.clicked.connect(lambda: self._set_profile("Public"))
        ctrl_row.addWidget(self._profile_priv_btn)
        ctrl_row.addWidget(self._profile_pub_btn)

        ctrl_row.addWidget(QLabel("IPv4 Metric:"))
        self._metric_spin = QSpinBox()
        self._metric_spin.setRange(1, 9999)
        self._metric_spin.setValue(10)
        ctrl_row.addWidget(self._metric_spin)
        self._metric_btn = QPushButton("Apply Metric")
        self._metric_btn.setObjectName("compactBtn")
        self._metric_btn.clicked.connect(self._apply_metric)
        ctrl_row.addWidget(self._metric_btn)
        ctrl_row.addStretch(1)
        nic_lay.addLayout(ctrl_row)
        lay.addWidget(nic_card)

        # NIC Presets & Advanced Properties Card
        adv_card, adv_lay = _make_card("NIC Tuning Presets & Advanced Properties")
        preset_row = QHBoxLayout()
        preset_row.addWidget(QLabel("Preset:"))
        self._preset_combo = QComboBox()
        for preset_name in nic_stack.NIC_PRESETS:
            self._preset_combo.addItem(preset_name)
        self._preset_combo.currentTextChanged.connect(self._update_preset_preview)
        preset_row.addWidget(self._preset_combo)

        self._apply_preset_btn = QPushButton("Apply Preset (Admin)")
        self._apply_preset_btn.setObjectName("secPrimaryBtn")
        self._apply_preset_btn.clicked.connect(self._apply_preset)
        preset_row.addWidget(self._apply_preset_btn)

        self._query_adv_btn = QPushButton("Read Advanced Properties")
        self._query_adv_btn.setObjectName("compactBtn")
        self._query_adv_btn.clicked.connect(self._query_advanced_props)
        preset_row.addWidget(self._query_adv_btn)
        preset_row.addStretch(1)
        adv_lay.addLayout(preset_row)

        self._preset_preview = QPlainTextEdit()
        self._preset_preview.setObjectName("detailPane")
        self._preset_preview.setReadOnly(True)
        self._preset_preview.setMaximumHeight(110)
        adv_lay.addWidget(self._preset_preview)

        self._adv_table = _make_table(
            ["Display Name", "Value", "Registry Keyword"],
            stretch_cols=(0, 1),
        )
        self._adv_table.setMinimumHeight(140)
        adv_lay.addWidget(self._adv_table)
        lay.addWidget(adv_card)

        # TCP Global Stack Card
        tcp_card, tcp_lay = _make_card("TCP/IP Global Stack Parameters (netsh int tcp)")
        tcp_ctrl = QHBoxLayout()
        tcp_ctrl.addWidget(QLabel("Parameter:"))
        self._tcp_key_combo = QComboBox()
        for k in ("autotuninglevel", "ecncapability", "rsc", "timestamps"):
            self._tcp_key_combo.addItem(k)
        self._tcp_key_combo.currentTextChanged.connect(self._sync_tcp_values)
        tcp_ctrl.addWidget(self._tcp_key_combo)

        tcp_ctrl.addWidget(QLabel("Value:"))
        self._tcp_val_combo = QComboBox()
        tcp_ctrl.addWidget(self._tcp_val_combo)

        self._tcp_apply_btn = QPushButton("Apply TCP Setting (Admin)")
        self._tcp_apply_btn.setObjectName("compactBtn")
        self._tcp_apply_btn.clicked.connect(self._apply_tcp_setting)
        tcp_ctrl.addWidget(self._tcp_apply_btn)
        tcp_ctrl.addStretch(1)
        tcp_lay.addLayout(tcp_ctrl)

        self._tcp_table = _make_table(["Parameter", "Active Value"], stretch_cols=(0, 1))
        self._tcp_table.setMinimumHeight(160)
        tcp_lay.addWidget(self._tcp_table)
        lay.addWidget(tcp_card)

        lay.addStretch(1)
        outer.addWidget(_wrap_scroll(content))

        self._sync_tcp_values(self._tcp_key_combo.currentText())
        self._update_preset_preview(self._preset_combo.currentText())

    def _sync_tcp_values(self, key: str) -> None:
        self._tcp_val_combo.clear()
        if key == "autotuninglevel":
            vals = ["normal", "disabled", "highlyrestricted", "restricted", "experimental"]
        else:
            vals = ["enabled", "disabled", "default"]
        for v in vals:
            self._tcp_val_combo.addItem(v)

    def _update_preset_preview(self, preset_name: str) -> None:
        lines = nic_stack.preview_nic_preset(preset_name)
        self._preset_preview.setPlainText("\n".join(lines))

    def _selected_adapter(self) -> str:
        return self._adapter_combo.currentText().strip()

    def _set_status(self, text: str, role: str = "muted") -> None:
        self._nic_status.setText(text)
        set_role(self._nic_status, role)

    def refresh(self) -> None:
        self._set_status("Refreshing NIC counters & TCP global stack...", "statusInfo")
        self._refresh_btn.setEnabled(False)

        def work(worker):
            nics = nic_stack.list_nic_stats()
            if worker.is_cancelled:
                return None
            tcp_ok, tcp_params, tcp_err = nic_stack.get_tcp_global_params()
            return nics, tcp_ok, tcp_params, tcp_err

        self._module.run_task(
            work,
            on_result=lambda res: self._on_refresh_done(res) if widget_is_valid(self) else None,
            on_error=lambda err: self._on_refresh_err(err) if widget_is_valid(self) else None,
        )

    def _on_refresh_err(self, err: str) -> None:
        self._refresh_btn.setEnabled(True)
        self._set_status(f"Refresh failed: {err}", "statusError")

    def _on_refresh_done(self, result: Any) -> None:
        self._refresh_btn.setEnabled(True)
        if result is None:
            return
        nics, tcp_ok, tcp_params, tcp_err = result
        self._nics = nics

        prev_adapter = self._adapter_combo.currentText()
        self._adapter_combo.blockSignals(True)
        self._adapter_combo.clear()
        for row in nics:
            self._adapter_combo.addItem(row["name"])
        if prev_adapter:
            idx = self._adapter_combo.findText(prev_adapter)
            if idx >= 0:
                self._adapter_combo.setCurrentIndex(idx)
        self._adapter_combo.blockSignals(False)

        self._nic_table.setRowCount(len(nics))
        active_cnt = 0
        cable_warns = 0
        total_err_drops = 0

        for r, row in enumerate(nics):
            if row["isup"]:
                active_cnt += 1
            if row["cable_degraded_warning"]:
                cable_warns += 1
            err_sum = row["errin"] + row["errout"]
            drop_sum = row["dropin"] + row["dropout"]
            total_err_drops += err_sum + drop_sum

            speed_txt = f"{row['speed_mbps']} Mbps" if row["speed_mbps"] > 0 else "—"
            cable_txt = "⚠ 100 Mbps (check cable/port)" if row["cable_degraded_warning"] else ("OK" if row["isup"] else "Down")

            self._nic_table.setItem(r, 0, QTableWidgetItem(row["name"]))
            self._nic_table.setItem(r, 1, centered_item("Up" if row["isup"] else "Down"))
            self._nic_table.setItem(r, 2, NumericSortItem(speed_txt, row["speed_mbps"]))
            self._nic_table.setItem(r, 3, NumericSortItem(str(row["mtu"]), row["mtu"]))
            self._nic_table.setItem(r, 4, NumericSortItem(f"{row['errin']} / {row['errout']}", err_sum))
            self._nic_table.setItem(r, 5, NumericSortItem(f"{row['dropin']} / {row['dropout']}", drop_sum))
            self._nic_table.setItem(r, 6, QTableWidgetItem(cable_txt))

        self._kpi_active.setText(f"{active_cnt} / {len(nics)}")
        self._kpi_cable.setText(str(cable_warns))
        self._kpi_errors.setText(str(total_err_drops))

        if tcp_ok:
            self._tcp_table.setRowCount(len(tcp_params))
            autotune_val = "—"
            for r, (k, v) in enumerate(tcp_params.items()):
                self._tcp_table.setItem(r, 0, QTableWidgetItem(k))
                self._tcp_table.setItem(r, 1, QTableWidgetItem(v))
                if "auto-tuning" in k.lower():
                    autotune_val = v
            self._kpi_autotune.setText(autotune_val)
            self._set_status(f"Loaded {len(nics)} adapters and {len(tcp_params)} TCP parameters.", "statusSuccess")
        else:
            self._tcp_table.setRowCount(0)
            self._kpi_autotune.setText("Unavailable")
            self._set_status(f"Loaded {len(nics)} adapters. TCP read error: {tcp_err}", "statusWarning")

    def _query_advanced_props(self) -> None:
        adapter = self._selected_adapter()
        if not adapter:
            self._set_status("Select an adapter first.", "statusWarning")
            return
        self._set_status(f"Reading advanced properties for '{adapter}'...", "statusInfo")
        self._query_adv_btn.setEnabled(False)

        def work(_worker):
            return nic_stack.get_nic_advanced_properties(adapter)

        def done(res):
            if not widget_is_valid(self):
                return
            self._query_adv_btn.setEnabled(True)
            ok, props, err = res
            if not ok:
                self._set_status(err, "statusError")
                return
            self._adv_table.setRowCount(len(props))
            for r, p in enumerate(props):
                self._adv_table.setItem(r, 0, QTableWidgetItem(p["DisplayName"]))
                self._adv_table.setItem(r, 1, QTableWidgetItem(p["DisplayValue"]))
                self._adv_table.setItem(r, 2, QTableWidgetItem(p["RegistryKeyword"]))
            self._set_status(f"Loaded {len(props)} advanced properties for '{adapter}'.", "statusSuccess")

        self._module.run_task(
            work,
            on_result=done,
            on_error=lambda e: (self._query_adv_btn.setEnabled(True), self._set_status(e, "statusError"))
            if widget_is_valid(self) else None,
        )

    def _apply_preset(self) -> None:
        if not self._module.require_admin(self):
            return
        adapter = self._selected_adapter()
        preset = self._preset_combo.currentText()
        if not adapter:
            self._set_status("Select an adapter first.", "statusWarning")
            return
        if QMessageBox.question(
                self, "Apply NIC preset",
                f"Change the advanced driver properties of '{adapter}' to the '{preset}' preset?\n\n"
                "The settings listed in the preview are written to the adapter driver and take "
                "effect when the adapter restarts (it may drop the connection for a few seconds). "
                "The previous values are not saved by this app: use Read Advanced Properties "
                "first if you want to note them.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self._set_status(f"Applying '{preset}' to '{adapter}'...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.apply_nic_preset(adapter, preset),
            on_result=lambda res: self._on_action_done(res, refresh_after=False) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _set_profile(self, category: str) -> None:
        if not self._module.require_admin(self):
            return
        adapter = self._selected_adapter()
        if not adapter:
            self._set_status("Select an adapter first.", "statusWarning")
            return
        self._set_status(f"Setting '{adapter}' profile to {category}...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.set_network_profile(adapter, category),
            on_result=lambda res: self._on_action_done(res) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _apply_metric(self) -> None:
        if not self._module.require_admin(self):
            return
        adapter = self._selected_adapter()
        metric = self._metric_spin.value()
        if not adapter:
            self._set_status("Select an adapter first.", "statusWarning")
            return
        self._set_status(f"Setting metric {metric} on '{adapter}'...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.set_interface_metric(adapter, metric),
            on_result=lambda res: self._on_action_done(res) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _apply_tcp_setting(self) -> None:
        if not self._module.require_admin(self):
            return
        key = self._tcp_key_combo.currentText()
        val = self._tcp_val_combo.currentText()
        self._set_status(f"Setting TCP {key}={val}...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.set_tcp_global_param(key, val),
            on_result=lambda res: self._on_action_done(res, refresh_after=True) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _flush_arp(self) -> None:
        if not self._module.require_admin(self):
            return
        self._set_status("Flushing ARP cache...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.flush_arp_cache(),
            on_result=lambda res: self._on_action_done(res) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _dhcp_renew(self) -> None:
        if not self._module.require_admin(self):
            return
        self._set_status("Renewing DHCP leases...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.dhcp_renew(),
            on_result=lambda res: self._on_action_done(res, refresh_after=True) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _on_action_done(self, res: tuple[bool, str], refresh_after: bool = False) -> None:
        ok, msg = res
        self._set_status(msg, "statusSuccess" if ok else "statusError")
        if ok and refresh_after:
            self.refresh()


# ---------------------------------------------------------------------------
# Tab 2: Packet Capture (pktmon)
# ---------------------------------------------------------------------------
class _PktmonTab(QWidget):
    def __init__(self, module: "NicStackModule") -> None:
        super().__init__()
        self._module = module
        self._build()

    def _build(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(10)

        info = QLabel(
            "Native Windows Packet Monitor (pktmon) captures live packets and inspects "
            "stack-level packet drops without third-party drivers (WinPcap/Npcap). "
            "Requires Administrator privileges."
        )
        info.setObjectName("secInfoStrip")
        info.setWordWrap(True)
        lay.addWidget(info)

        card, card_lay = _make_card("Capture Filters & Output Files")

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("IP / CIDR Filter:"))
        self._ip_edit = QLineEdit()
        self._ip_edit.setPlaceholderText("Optional (e.g. 1.1.1.1 or 192.168.1.0/24)")
        row1.addWidget(self._ip_edit, 1)

        row1.addWidget(QLabel("Port (0 = Any):"))
        self._port_spin = QSpinBox()
        self._port_spin.setRange(0, 65535)
        self._port_spin.setValue(0)
        row1.addWidget(self._port_spin)
        card_lay.addLayout(row1)

        default_etl = os.path.join(tempfile.gettempdir(), "WinClientTool_PktMon.etl")
        default_pcap = os.path.join(tempfile.gettempdir(), "WinClientTool_PktMon.pcapng")

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("ETL Path:"))
        self._etl_edit = QLineEdit(default_etl)
        self._etl_edit.setObjectName("mono")
        row2.addWidget(self._etl_edit, 1)
        browse_etl = QPushButton("Browse…")
        browse_etl.setObjectName("compactBtn")
        browse_etl.clicked.connect(self._browse_etl)
        row2.addWidget(browse_etl)
        card_lay.addLayout(row2)

        row3 = QHBoxLayout()
        row3.addWidget(QLabel("PCAPNG Output:"))
        self._pcap_edit = QLineEdit(default_pcap)
        self._pcap_edit.setObjectName("mono")
        row3.addWidget(self._pcap_edit, 1)
        browse_pcap = QPushButton("Browse…")
        browse_pcap.setObjectName("compactBtn")
        browse_pcap.clicked.connect(self._browse_pcap)
        row3.addWidget(browse_pcap)
        card_lay.addLayout(row3)

        btn_row = QHBoxLayout()
        self._start_btn = QPushButton("Start Capture")
        self._start_btn.setObjectName("secPrimaryBtn")
        self._start_btn.clicked.connect(self._start_capture)
        self._stop_btn = QPushButton("Stop & Convert to PCAPNG")
        self._stop_btn.setObjectName("compactBtn")
        self._stop_btn.clicked.connect(self._stop_capture)
        self._drops_btn = QPushButton("Read Drop Counters")
        self._drops_btn.setObjectName("compactBtn")
        self._drops_btn.clicked.connect(self._read_drops)
        self._status = QLabel("Idle")
        set_role(self._status, "muted")

        btn_row.addWidget(self._start_btn)
        btn_row.addWidget(self._stop_btn)
        btn_row.addWidget(self._drops_btn)
        btn_row.addWidget(self._status, 1)
        card_lay.addLayout(btn_row)

        lay.addWidget(card)

        out_card, out_lay = _make_card("pktmon Output & Drop Counters")
        self._output = QPlainTextEdit()
        self._output.setObjectName("detailPane")
        self._output.setReadOnly(True)
        out_lay.addWidget(self._output, 1)
        lay.addWidget(out_card, 1)

    def _browse_etl(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Select ETL Trace File", self._etl_edit.text(), "ETL Files (*.etl)")
        if path:
            self._etl_edit.setText(path)

    def _browse_pcap(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Select PCAPNG Output", self._pcap_edit.text(), "PCAPNG Files (*.pcapng)")
        if path:
            self._pcap_edit.setText(path)

    def _set_status(self, text: str, role: str) -> None:
        self._status.setText(text)
        set_role(self._status, role)

    def _start_capture(self) -> None:
        if not self._module.require_admin(self):
            return
        port = self._port_spin.value() or None
        ip_filter = self._ip_edit.text().strip()
        etl_path = self._etl_edit.text().strip()
        self._set_status("Starting pktmon capture...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.pktmon_start_capture(port_filter=port, ip_filter=ip_filter, etl_path=etl_path),
            on_result=lambda res: self._handle_result(res) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _stop_capture(self) -> None:
        if not self._module.require_admin(self):
            return
        etl_path = self._etl_edit.text().strip()
        pcap_path = self._pcap_edit.text().strip()
        self._set_status("Stopping capture and converting...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.pktmon_stop_and_convert(etl_path=etl_path, pcapng_path=pcap_path),
            on_result=lambda res: self._handle_result(res) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _read_drops(self) -> None:
        if not self._module.require_admin(self):
            return
        self._set_status("Reading pktmon drop counters...", "statusInfo")
        self._module.run_task(
            lambda _w: nic_stack.pktmon_drop_counters(),
            on_result=lambda res: self._handle_result(res) if widget_is_valid(self) else None,
            on_error=lambda e: self._set_status(e, "statusError") if widget_is_valid(self) else None,
        )

    def _handle_result(self, res: tuple[bool, str]) -> None:
        ok, msg = res
        self._set_status("Completed" if ok else "Failed", "statusSuccess" if ok else "statusError")
        self._output.appendPlainText(msg)
        self._output.appendPlainText("-" * 56)


# ---------------------------------------------------------------------------
# Tab 3: Proxy, WSL2 & TLS
# ---------------------------------------------------------------------------
class _ProxyWslTlsTab(QWidget):
    def __init__(self, module: "NicStackModule") -> None:
        super().__init__()
        self._module = module
        self._build()

    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        content = QWidget()
        lay = QVBoxLayout(content)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(10)

        # Unified Proxy Card
        proxy_card, proxy_lay = _make_card("Unified Proxy Inspector (WinINET / WinHTTP / Environment)")
        p_row = QHBoxLayout()
        self._proxy_refresh_btn = QPushButton("Inspect Proxies")
        self._proxy_refresh_btn.setObjectName("secPrimaryBtn")
        self._proxy_refresh_btn.clicked.connect(self.refresh_proxy_and_wsl)
        self._proxy_clear_btn = QPushButton("Clear All Proxies")
        self._proxy_clear_btn.setObjectName("compactBtn")
        self._proxy_clear_btn.clicked.connect(self._clear_proxies)
        self._proxy_status = QLabel("Not inspected yet")
        set_role(self._proxy_status, "muted")
        p_row.addWidget(self._proxy_refresh_btn)
        p_row.addWidget(self._proxy_clear_btn)
        p_row.addWidget(self._proxy_status, 1)
        proxy_lay.addLayout(p_row)

        self._proxy_table = _make_table(["Layer", "Setting", "Value"], stretch_cols=(2,))
        self._proxy_table.setMinimumHeight(170)
        proxy_lay.addWidget(self._proxy_table)
        lay.addWidget(proxy_card)

        # WSL2 / Hyper-V Subnet Conflicts Card
        wsl_card, wsl_lay = _make_card("WSL2 / Hyper-V / Docker Virtual Subnet Conflict Detector")
        self._wsl_status = QLabel("No scan run yet")
        set_role(self._wsl_status, "muted")
        wsl_lay.addWidget(self._wsl_status)

        self._wsl_table = _make_table(
            ["Virtual Adapter", "Virtual Subnet", "Physical Adapter", "Physical Subnet", "Recommendation"],
            stretch_cols=(4,),
        )
        self._wsl_table.setMinimumHeight(110)
        wsl_lay.addWidget(self._wsl_table)
        lay.addWidget(wsl_card)

        # TLS Certificate Inspector Card
        tls_card, tls_lay = _make_card("TLS Certificate & Handshake Inspector")
        tls_row = QHBoxLayout()
        tls_row.addWidget(QLabel("Host:"))
        self._tls_host = QLineEdit()
        self._tls_host.setPlaceholderText("e.g. google.com or github.com")
        self._tls_host.returnPressed.connect(self._inspect_tls)
        tls_row.addWidget(self._tls_host, 1)

        tls_row.addWidget(QLabel("Port:"))
        self._tls_port = QSpinBox()
        self._tls_port.setRange(1, 65535)
        self._tls_port.setValue(443)
        tls_row.addWidget(self._tls_port)

        self._tls_btn = QPushButton("Inspect TLS")
        self._tls_btn.setObjectName("secPrimaryBtn")
        self._tls_btn.clicked.connect(self._inspect_tls)
        tls_row.addWidget(self._tls_btn)
        tls_lay.addLayout(tls_row)

        self._tls_status = QLabel("Enter a host and click Inspect TLS.")
        set_role(self._tls_status, "muted")
        tls_lay.addWidget(self._tls_status)

        self._tls_output = QPlainTextEdit()
        self._tls_output.setObjectName("detailPane")
        self._tls_output.setReadOnly(True)
        self._tls_output.setMinimumHeight(140)
        tls_lay.addWidget(self._tls_output)
        lay.addWidget(tls_card)

        lay.addStretch(1)
        outer.addWidget(_wrap_scroll(content))

    def refresh_proxy_and_wsl(self) -> None:
        self._proxy_status.setText("Inspecting proxy layers & virtual subnets...")
        set_role(self._proxy_status, "statusInfo")

        def work(_worker):
            proxy = nic_stack.get_unified_proxy_state()
            conflicts = nic_stack.detect_virtual_subnet_conflicts()
            return proxy, conflicts

        self._module.run_task(
            work,
            on_result=lambda res: self._on_proxy_wsl_done(res) if widget_is_valid(self) else None,
            on_error=lambda e: self._on_proxy_wsl_err(e) if widget_is_valid(self) else None,
        )

    def _on_proxy_wsl_err(self, err: str) -> None:
        self._proxy_status.setText(f"Inspection failed: {err}")
        set_role(self._proxy_status, "statusError")

    def _on_proxy_wsl_done(self, res: Any) -> None:
        proxy, conflicts = res
        wi = proxy["wininet"]
        wh = proxy["winhttp"]
        env = proxy["env"]

        rows = [
            ("WinINET (HKCU)", "ProxyEnable", "Enabled" if wi["proxy_enable"] else "Disabled"),
            ("WinINET (HKCU)", "ProxyServer", wi["proxy_server"] or "(none)"),
            ("WinINET (HKCU)", "AutoConfigURL (PAC)", wi["auto_config_url"] or "(none)"),
            ("WinHTTP (netsh)", "Mode", "Direct Access" if wh["direct"] else "Proxy Configured"),
            ("WinHTTP (netsh)", "Proxy Server", wh["proxy_server"] or "(none)"),
            ("Environment", "HTTP_PROXY", env["HTTP_PROXY"] or "(unset)"),
            ("Environment", "HTTPS_PROXY", env["HTTPS_PROXY"] or "(unset)"),
            ("Environment", "ALL_PROXY", env["ALL_PROXY"] or "(unset)"),
        ]
        self._proxy_table.setRowCount(len(rows))
        for r, (layer, setting, val) in enumerate(rows):
            self._proxy_table.setItem(r, 0, QTableWidgetItem(layer))
            self._proxy_table.setItem(r, 1, QTableWidgetItem(setting))
            self._proxy_table.setItem(r, 2, QTableWidgetItem(val))

        if proxy["any_active"]:
            self._proxy_status.setText("Active proxy configuration detected.")
            set_role(self._proxy_status, "statusWarning")
        else:
            self._proxy_status.setText("All proxy layers are direct / clear.")
            set_role(self._proxy_status, "statusSuccess")

        self._wsl_table.setRowCount(len(conflicts))
        for r, c in enumerate(conflicts):
            self._wsl_table.setItem(r, 0, QTableWidgetItem(c["virtual_adapter"]))
            self._wsl_table.setItem(r, 1, centered_item(c["virtual_network"]))
            self._wsl_table.setItem(r, 2, QTableWidgetItem(c["physical_adapter"]))
            self._wsl_table.setItem(r, 3, centered_item(c["physical_network"]))
            self._wsl_table.setItem(r, 4, QTableWidgetItem(c["recommendation"]))

        if conflicts:
            self._wsl_status.setText(f"⚠ {len(conflicts)} virtual/physical IPv4 subnet conflict(s) detected!")
            set_role(self._wsl_status, "statusError")
        else:
            self._wsl_status.setText("No virtual/physical IPv4 subnet conflicts detected.")
            set_role(self._wsl_status, "statusSuccess")

    def _clear_proxies(self) -> None:
        reply = QMessageBox.question(
            self,
            "Clear All Proxies",
            "Disable WinINET proxy, reset WinHTTP proxy to direct access, and unset process proxy variables?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._proxy_status.setText("Clearing proxies...")
        set_role(self._proxy_status, "statusInfo")

        def done(res):
            if not widget_is_valid(self):
                return
            ok, msg = res
            self._proxy_status.setText(msg)
            set_role(self._proxy_status, "statusSuccess" if ok else "statusWarning")
            self.refresh_proxy_and_wsl()

        self._module.run_task(
            lambda _w: nic_stack.clear_all_proxies(),
            on_result=done,
            on_error=lambda e: self._on_proxy_wsl_err(e) if widget_is_valid(self) else None,
        )

    def _inspect_tls(self) -> None:
        host = self._tls_host.text().strip()
        port = self._tls_port.value()
        if not host:
            self._tls_status.setText("Enter a hostname to inspect.")
            set_role(self._tls_status, "statusWarning")
            return
        self._tls_status.setText(f"Connecting to {host}:{port}...")
        set_role(self._tls_status, "statusInfo")
        self._tls_btn.setEnabled(False)

        def done(res):
            if not widget_is_valid(self):
                return
            self._tls_btn.setEnabled(True)
            ok, info, err = res
            if not ok:
                self._tls_status.setText(err)
                set_role(self._tls_status, "statusError")
                self._tls_output.setPlainText(err)
                return

            days = info.get("days_left")
            if days is not None and days < 0:
                self._tls_status.setText(f"Certificate EXPIRED ({abs(days)} days ago)")
                set_role(self._tls_status, "statusError")
            elif days is not None and days <= 30:
                self._tls_status.setText(f"Certificate expires soon ({days} days remaining)")
                set_role(self._tls_status, "statusWarning")
            else:
                days_txt = f"{days} days remaining" if days is not None else "valid"
                self._tls_status.setText(f"Valid TLS certificate ({days_txt})")
                set_role(self._tls_status, "statusSuccess")

            lines = [
                f"Host:       {info['host']}:{info['port']}",
                f"Protocol:   {info['protocol']}",
                f"Cipher:     {info['cipher']} ({info['cipher_bits']} bits)",
                f"Subject CN: {info['common_name'] or '(none)'}",
                f"Issuer:     {info['issuer_org'] or '(none)'}",
                f"Not Before: {info['notBefore']}",
                f"Not After:  {info['notAfter']}",
                f"Days Left:  {info['days_left']}",
            ]
            if info.get("san"):
                lines.append(f"SANs ({len(info['san'])}): {', '.join(info['san'][:12])}")
            self._tls_output.setPlainText("\n".join(lines))

        self._module.run_task(
            lambda _w: nic_stack.inspect_tls_cert(host, port),
            on_result=done,
            on_error=lambda e: (self._tls_btn.setEnabled(True), self._tls_status.setText(e), set_role(self._tls_status, "statusError"))
            if widget_is_valid(self) else None,
        )


# ---------------------------------------------------------------------------
# Tab 4: Subnet / CIDR Calculator
# ---------------------------------------------------------------------------
class _SubnetCalcTab(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._build()

    def _build(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(10)

        card, card_lay = _make_card("IPv4 / IPv6 Subnet & CIDR Calculator")

        in_row = QHBoxLayout()
        in_row.addWidget(QLabel("CIDR:"))
        self._cidr_edit = QLineEdit("192.168.1.0/24")
        self._cidr_edit.setObjectName("mono")
        self._cidr_edit.returnPressed.connect(self._calculate)
        in_row.addWidget(self._cidr_edit, 1)

        calc_btn = QPushButton("Calculate")
        calc_btn.setObjectName("secPrimaryBtn")
        calc_btn.clicked.connect(self._calculate)
        in_row.addWidget(calc_btn)
        card_lay.addLayout(in_row)

        sample_row = QHBoxLayout()
        sample_row.addWidget(QLabel("Examples:"))
        for sample in ("192.168.1.0/24", "10.0.0.0/16", "172.16.10.5/28", "192.168.50.1/30", "fd00:1234::/64"):
            b = QPushButton(sample)
            b.setToolTip(f"Fill in {sample} and calculate it.")
            b.setObjectName("compactBtn")
            b.clicked.connect(lambda _c=False, s=sample: self._load_sample(s))
            sample_row.addWidget(b)
        sample_row.addStretch(1)
        card_lay.addLayout(sample_row)

        self._status = QLabel("Ready")
        set_role(self._status, "muted")
        card_lay.addWidget(self._status)

        self._table = _make_table(["Field", "Value"], stretch_cols=(1,))
        card_lay.addWidget(self._table, 1)
        lay.addWidget(card, 1)

        self._calculate()

    def _load_sample(self, cidr: str) -> None:
        self._cidr_edit.setText(cidr)
        self._calculate()

    def _calculate(self) -> None:
        ok, data, err = nic_stack.calculate_subnet(self._cidr_edit.text())
        if not ok:
            self._status.setText(err)
            set_role(self._status, "statusError")
            self._table.setRowCount(0)
            return

        self._status.setText(f"Valid IPv{data['version']} subnet: {data['cidr']}")
        set_role(self._status, "statusSuccess")

        rows = [
            ("Canonical CIDR", data["cidr"]),
            ("Network Address", data["network"]),
            ("Broadcast Address", data["broadcast"]),
            ("Subnet Mask", data["netmask"]),
            ("Wildcard Mask", data["wildcard"]),
            ("First Usable Host", data["first_host"]),
            ("Last Usable Host", data["last_host"]),
            ("Usable Hosts", f"{data['usable_hosts']:,}"),
            ("Total Addresses", f"{data['total_addresses']:,}"),
            ("IP Class / Scope", data["scope"]),
        ]
        self._table.setRowCount(len(rows))
        for r, (label, val) in enumerate(rows):
            self._table.setItem(r, 0, QTableWidgetItem(label))
            self._table.setItem(r, 1, QTableWidgetItem(val))


# ---------------------------------------------------------------------------
# Main Module
# ---------------------------------------------------------------------------
class NicStackModule(BaseModule):
    """NIC Tuning, TCP/IP Stack, Native pktmon, Proxy/WSL2/TLS & CIDR module."""

    name = "NIC & Stack Pro"
    icon = "⚙️"
    description = (
        "NIC tuning & error counters, TCP global stack, native pktmon capture/drops, "
        "unified proxy manager, TLS inspector, and CIDR calculator."
    )
    requires_admin = False
    group = ModuleGroup.SYSTEM

    def __init__(self) -> None:
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._tabs: Optional[QTabWidget] = None
        self._nic_tab: Optional[_NicTcpTab] = None
        self._pktmon_tab: Optional[_PktmonTab] = None
        self._proxy_tab: Optional[_ProxyWslTlsTab] = None
        self._subnet_tab: Optional[_SubnetCalcTab] = None
        self._loaded = False
        self._proxy_loaded = False

    def on_start(self, app) -> None:
        self.app = app

    def create_widget(self) -> QWidget:
        root = QWidget()
        lay = QVBoxLayout(root)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(6)

        self._tabs = QTabWidget()
        self._nic_tab = _NicTcpTab(self)
        self._pktmon_tab = _PktmonTab(self)
        self._proxy_tab = _ProxyWslTlsTab(self)
        self._subnet_tab = _SubnetCalcTab()

        self._tabs.addTab(self._nic_tab, "NIC & TCP Stack")
        self._tabs.addTab(self._pktmon_tab, "Packet Capture (pktmon)")
        self._tabs.addTab(self._proxy_tab, "Proxy, WSL2 & TLS")
        self._tabs.addTab(self._subnet_tab, "Subnet Calculator")
        self._tabs.currentChanged.connect(self._on_tab_changed)

        lay.addWidget(self._tabs, 1)
        from ui.help import pane_help
        pane_help.apply(root, _INTRO, _CONTROLS, _HEADERS, _FIELDS, _TABS)
        self._widget = root
        return root

    def _on_tab_changed(self, index: int) -> None:
        if index == 2 and not self._proxy_loaded and self._proxy_tab is not None:
            self._proxy_loaded = True
            self._proxy_tab.refresh_proxy_and_wsl()

    def run_task(
        self,
        fn: Callable,
        on_result: Optional[Callable] = None,
        on_error: Optional[Callable] = None,
    ) -> Worker:
        w = Worker(fn)
        if on_result is not None:
            w.signals.result.connect(on_result)
        if on_error is not None:
            w.signals.error.connect(on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)
        return w

    def _cancel_all(self) -> None:
        for w in self._workers:
            w.cancel()
        self._workers.clear()

    def on_activate(self) -> None:
        if not self._loaded:
            self._loaded = True
            self.refresh_data()

    def refresh_data(self) -> None:
        if not widget_is_valid(self._widget):
            return
        if self._nic_tab is not None and widget_is_valid(self._nic_tab):
            self._nic_tab.refresh()

    def on_deactivate(self) -> None:
        self._cancel_all()

    def on_stop(self) -> None:
        self._cancel_all()
