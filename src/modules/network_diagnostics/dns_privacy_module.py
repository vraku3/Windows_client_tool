"""DNS & Privacy Pro UI module for WinClientTool.

Thin PyQt6 interface over ``modules.network_diagnostics.dns_privacy`` with
three sub-tabs:
1. DNS & DoH Switcher
2. Record Inspector & Propagation
3. Privacy, Hijack & RDAP

Uses exclusively named QSS roles (no inline stylesheets).
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.table_ui import centered_item, fit_table, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker
from modules.network_diagnostics import dns_privacy

logger = logging.getLogger(__name__)


_INTRO = ("Choose and test DNS servers, including encrypted DNS-over-HTTPS, look up DNS records and compare "
          "answers from six public resolvers, check whether your DNS hides or redirects names, and see who "
          "owns an IP or domain. Lookups change nothing; Apply Selected Preset, Restore Backup and the LLMNR "
          "buttons change Windows settings.")
_TABS = {
    "DNS & DoH Switcher": "See and change the DNS servers of an adapter, back them up, and test a DNS-over-HTTPS server.",
    "Record Inspector & Propagation": "Look up one DNS record and compare what six public resolvers answer for it. Reads only.",
    "Privacy, Hijack & RDAP": "LLMNR policy, a check for blocked or redirected names, and IP/domain ownership (RDAP).",
}
_CONTROLS = {
    "Refresh": "Read the adapter's DNS settings again. Changes nothing.",
    "Flush DNS Cache": "Empty Windows' DNS resolver cache (ipconfig /flushdns) so names are looked up again.",
    "Export Backup": "Save every adapter's current DNS servers to a JSON file, so they can be restored.",
    "Restore Backup": "Put back the DNS servers saved in a backup file. Administrator rights are required.",
    "Enable Windows 11 DoH Auto-Upgrade": "When applying a preset, also tell Windows to use DNS-over-HTTPS with that server when it supports it.",
    "Apply Selected Preset": "Set the selected adapter's DNS servers to the selected preset. Asks first; administrator rights are required.",
    "Test DoH": "Send one DNS-over-HTTPS query for the domain to the URL and show the answer and time. Changes nothing.",
    "Lookup Record": "Look up the record type for the domain, through the optional server if given.",
    "Check Propagation (6 Resolvers)": "Ask six public resolvers for the same record and compare their answers.",
    "A": "DNS record type to look up.",
    "Optional DNS server (e.g. 1.1.1.1)": "Server to ask. Empty uses this PC's own DNS servers.",
    "Domain (e.g. example.com)": "Domain name to look up.",
    "Disable LLMNR (Recommended)": "Set the policy that turns off LLMNR, an old local name lookup that attackers can answer to steal logins. Administrator rights are required.",
    "Enable LLMNR": "Set the LLMNR policy back to allowed. Administrator rights are required.",
    "Run Sinkhole & Hijack Audit": "Resolve known ad/telemetry and test names through your DNS and report which are blocked or redirected. Reads only.",
    "IP address or domain (e.g. 1.1.1.1 or example.com)": "IP address or domain to look up in RDAP.",
    "RDAP Lookup": "Ask the public RDAP registry who owns this IP range or domain. Reads only.",
}
_FIELDS = {
    "_adapter_combo": "Network adapter whose DNS settings are shown and changed.",
    "_doh_url_edit": "DNS-over-HTTPS URL to test.",
    "_doh_domain_edit": "Domain the DoH test looks up.",
    "_domain_edit": "Domain name to look up.",
    "_type_combo": "DNS record type to look up.",
    "_rdap_input": "IP address or domain to look up in RDAP.",
}
_HEADERS = {
    "Preset": "Name of the DNS provider preset.",
    "Category": "What the preset is for: speed, privacy, malware or family filtering.",
    "Primary DNS": "First DNS server the adapter will use.",
    "Secondary DNS": "Backup DNS server.",
    "DoH Template": "DNS-over-HTTPS address Windows uses for this server.",
    "Description": "What this provider filters or promises.",
    "Server IP": "DNS server address.",
    "Auto-Upgrade": "Whether Windows switches to DNS-over-HTTPS automatically for this server.",
    "UDP Fallback": "Whether Windows may fall back to plain, unencrypted DNS when HTTPS fails.",
    "Resolver": "Public DNS resolver asked.",
    "Status": "Whether the resolver answered.",
    "RTT (ms)": "Time the resolver took to answer.",
    "Answers": "Records the resolver returned.",
    "Test Domain": "Name tested.",
    "Resolved IPs": "Addresses your DNS returned for it.",
    "Result": "OK, blocked (sinkholed to 0.0.0.0 or similar) or redirected.",
}


def _make_kpi_tile(title: str, initial: str = "—") -> tuple[QFrame, QLabel]:
    tile = QFrame()
    tile.setObjectName("secKpiTile")
    lay = QVBoxLayout(tile)
    lay.setContentsMargins(10, 6, 10, 6)
    lay.setSpacing(2)
    lbl = QLabel(title)
    lbl.setObjectName("secKpiLabel")
    val = QLabel(initial)
    val.setObjectName("secKpiValue")
    val.setWordWrap(True)
    lay.addWidget(lbl)
    lay.addWidget(val)
    return tile, val


def _make_table(headers: List[str], stretch: tuple[int, ...] = (), content: tuple[int, ...] = ()) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.verticalHeader().setVisible(False)
    fit_table(table, stretch=stretch, content=content)
    return table


# ---------------------------------------------------------------------------
# Sub-tab 1: DNS & DoH Switcher
# ---------------------------------------------------------------------------

class _DnsSwitcherTab(QWidget):
    """Adapter selector, curated DNS presets, DoH table & live DoH tester."""

    def __init__(self, module: "DnsPrivacyModule", parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._module = module
        self._adapters: List[dict] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(8)

        # KPI bar
        kpi_bar = QFrame()
        kpi_bar.setObjectName("secCategoryBar")
        kpi_lay = QHBoxLayout(kpi_bar)
        kpi_lay.setContentsMargins(6, 6, 6, 6)
        kpi_lay.setSpacing(8)
        t1, self._kpi_adapter = _make_kpi_tile("Active Adapter")
        t2, self._kpi_dns = _make_kpi_tile("Current DNS")
        t3, self._kpi_doh = _make_kpi_tile("Windows DoH Entries")
        t4, self._kpi_llmnr = _make_kpi_tile("LLMNR Policy")
        for tile in (t1, t2, t3, t4):
            kpi_lay.addWidget(tile, 1)
        root.addWidget(kpi_bar)

        # Adapter toolbar
        bar = QHBoxLayout()
        bar.setSpacing(6)
        bar.addWidget(QLabel("Network Adapter:"))
        self._adapter_combo = QComboBox()
        self._adapter_combo.currentIndexChanged.connect(self._on_adapter_changed)
        bar.addWidget(self._adapter_combo, 1)

        self._refresh_btn = QPushButton("Refresh")
        self._refresh_btn.setObjectName("compactBtn")
        self._refresh_btn.clicked.connect(self.refresh)
        bar.addWidget(self._refresh_btn)

        self._flush_btn = QPushButton("Flush DNS Cache")
        self._flush_btn.setObjectName("compactBtn")
        self._flush_btn.clicked.connect(self._on_flush_dns)
        bar.addWidget(self._flush_btn)

        self._export_btn = QPushButton("Export Backup")
        self._export_btn.setObjectName("compactBtn")
        self._export_btn.clicked.connect(self._on_export_backup)
        bar.addWidget(self._export_btn)

        self._restore_btn = QPushButton("Restore Backup")
        self._restore_btn.setObjectName("compactBtn")
        self._restore_btn.clicked.connect(self._on_restore_backup)
        bar.addWidget(self._restore_btn)
        root.addLayout(bar)

        # Splitter: Presets card (top) + DoH card (bottom)
        splitter = QSplitter(Qt.Orientation.Vertical)

        # Presets card
        preset_card = QFrame()
        preset_card.setObjectName("secPanelCard")
        p_lay = QVBoxLayout(preset_card)
        p_lay.setContentsMargins(10, 8, 10, 8)
        p_lay.setSpacing(6)

        p_hdr = QHBoxLayout()
        p_title = QLabel("Curated DNS & DoH Presets")
        p_title.setObjectName("secCardTitle")
        p_hdr.addWidget(p_title)
        p_hdr.addStretch(1)
        self._doh_check = QCheckBox("Enable Windows 11 DoH Auto-Upgrade")
        self._doh_check.setChecked(True)
        p_hdr.addWidget(self._doh_check)
        self._apply_btn = QPushButton("Apply Selected Preset")
        self._apply_btn.setObjectName("secPrimaryBtn")
        self._apply_btn.clicked.connect(self._on_apply_preset)
        p_hdr.addWidget(self._apply_btn)
        p_lay.addLayout(p_hdr)

        self._preset_table = _make_table(
            ["Preset", "Category", "Primary DNS", "Secondary DNS", "DoH Template", "Description"],
            stretch=(4, 5),
            content=(0, 1, 2, 3),
        )
        self._populate_presets()
        p_lay.addWidget(self._preset_table, 1)
        splitter.addWidget(preset_card)

        # DoH Inspector & Tester card
        doh_card = QFrame()
        doh_card.setObjectName("secPanelCard")
        d_lay = QVBoxLayout(doh_card)
        d_lay.setContentsMargins(10, 8, 10, 8)
        d_lay.setSpacing(6)

        d_title = QLabel("Windows DoH Configuration & Live DoH Tester")
        d_title.setObjectName("secCardTitle")
        d_lay.addWidget(d_title)

        test_row = QHBoxLayout()
        test_row.setSpacing(6)
        self._doh_url_edit = QLineEdit("https://cloudflare-dns.com/dns-query")
        self._doh_url_edit.setObjectName("mono")
        self._doh_url_edit.setPlaceholderText("https://cloudflare-dns.com/dns-query")
        self._doh_domain_edit = QLineEdit("example.com")
        self._doh_domain_edit.setPlaceholderText("Domain to query")
        self._test_doh_btn = QPushButton("Test DoH")
        self._test_doh_btn.setObjectName("compactBtn")
        self._test_doh_btn.clicked.connect(self._on_test_doh)
        test_row.addWidget(QLabel("DoH URL:"))
        test_row.addWidget(self._doh_url_edit, 2)
        test_row.addWidget(QLabel("Domain:"))
        test_row.addWidget(self._doh_domain_edit, 1)
        test_row.addWidget(self._test_doh_btn)
        d_lay.addLayout(test_row)

        self._doh_test_lbl = QLabel("Ready to test HTTPS DNS-over-HTTPS JSON endpoint.")
        set_role(self._doh_test_lbl, "muted")
        d_lay.addWidget(self._doh_test_lbl)

        self._doh_table = _make_table(
            ["Server IP", "DoH Template", "Auto-Upgrade", "UDP Fallback"],
            stretch=(1,),
            content=(0, 2, 3),
        )
        d_lay.addWidget(self._doh_table, 1)
        splitter.addWidget(doh_card)

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter, 1)

        # Status strip
        self._status = QLabel("Select an adapter and preset to configure DNS & DoH.")
        self._status.setObjectName("secInfoStrip")
        self._status.setWordWrap(True)
        root.addWidget(self._status)

    def _populate_presets(self) -> None:
        self._preset_table.setRowCount(len(dns_privacy.DNS_PRESETS))
        for row, preset in enumerate(dns_privacy.DNS_PRESETS):
            self._preset_table.setItem(row, 0, centered_item(preset.name))
            self._preset_table.setItem(row, 1, centered_item(preset.category))
            self._preset_table.setItem(row, 2, centered_item(preset.primary or "DHCP"))
            self._preset_table.setItem(row, 3, centered_item(preset.secondary or "—"))
            self._preset_table.setItem(row, 4, centered_item(preset.doh_template or "—"))
            self._preset_table.setItem(row, 5, centered_item(preset.description))
        if dns_privacy.DNS_PRESETS:
            self._preset_table.selectRow(0)

    def refresh(self) -> None:
        self._refresh_btn.setEnabled(False)
        self._status.setText("Refreshing adapters, DoH configuration, and LLMNR status...")
        set_role(self._status, "statusInfo")

        def _work(worker: Worker) -> dict:
            adapters = dns_privacy.list_active_adapters()
            if worker.is_cancelled:
                return {}
            doh_ok, doh_entries, doh_msg = dns_privacy.list_doh_servers()
            if worker.is_cancelled:
                return {}
            llmnr = dns_privacy.get_llmnr_status()
            return {
                "adapters": adapters,
                "doh_ok": doh_ok,
                "doh_entries": doh_entries,
                "doh_msg": doh_msg,
                "llmnr": llmnr,
            }

        self._module.run_worker(
            _work,
            on_result=self._on_refresh_done,
            on_error=self._on_refresh_error,
            guard_widget=self,
        )

    def _on_refresh_done(self, data: dict) -> None:
        self._refresh_btn.setEnabled(True)
        if not data:
            return
        self._adapters = data.get("adapters", [])
        prev_name = self._adapter_combo.currentData()
        self._adapter_combo.blockSignals(True)
        self._adapter_combo.clear()
        for adapter in self._adapters:
            dns_txt = ", ".join(adapter["dns_servers"]) if adapter["dns_servers"] else "DHCP"
            label = f"{adapter['name']} ({adapter['ip']}) — DNS: {dns_txt}"
            self._adapter_combo.addItem(label, adapter["name"])
        if prev_name:
            idx = self._adapter_combo.findData(prev_name)
            if idx >= 0:
                self._adapter_combo.setCurrentIndex(idx)
        self._adapter_combo.blockSignals(False)
        self._on_adapter_changed()

        doh_entries = data.get("doh_entries", [])
        self._kpi_doh.setText(str(len(doh_entries)) if data.get("doh_ok") else "N/A")
        self._doh_table.setRowCount(len(doh_entries))
        for row, entry in enumerate(doh_entries):
            self._doh_table.setItem(row, 0, centered_item(entry.get("server", "")))
            self._doh_table.setItem(row, 1, centered_item(entry.get("doh_template", "")))
            self._doh_table.setItem(row, 2, centered_item(entry.get("auto_upgrade", "")))
            self._doh_table.setItem(row, 3, centered_item(entry.get("udp_fallback", "")))

        llmnr = data.get("llmnr")
        if llmnr is True:
            self._kpi_llmnr.setText("Enabled")
        elif llmnr is False:
            self._kpi_llmnr.setText("Disabled (Hardened)")
        else:
            self._kpi_llmnr.setText("Unknown")

        self._status.setText(
            f"Found {len(self._adapters)} active adapter(s). {data.get('doh_msg', '')}"
        )
        set_role(self._status, "statusSuccess" if self._adapters else "statusWarning")

    def _on_refresh_error(self, msg: str) -> None:
        self._refresh_btn.setEnabled(True)
        self._status.setText(f"Refresh failed: {msg}")
        set_role(self._status, "statusError")

    def _on_adapter_changed(self) -> None:
        idx = self._adapter_combo.currentIndex()
        if idx < 0 or idx >= len(self._adapters):
            self._kpi_adapter.setText("None")
            self._kpi_dns.setText("—")
            return
        adapter = self._adapters[idx]
        self._kpi_adapter.setText(f"{adapter['name']} ({adapter['ip']})")
        dns_list = adapter.get("dns_servers") or []
        mode = "DHCP" if adapter.get("dhcp_dns") else "Static"
        self._kpi_dns.setText(f"{', '.join(dns_list) or 'Auto'} ({mode})")

    def _on_apply_preset(self) -> None:
        iface = self._adapter_combo.currentData()
        if not iface:
            self._status.setText("No active adapter selected.")
            set_role(self._status, "statusWarning")
            return
        row = self._preset_table.currentRow()
        if row < 0 or row >= len(dns_privacy.DNS_PRESETS):
            self._status.setText("Select a DNS preset from the table first.")
            set_role(self._status, "statusWarning")
            return

        preset = dns_privacy.DNS_PRESETS[row]
        enable_doh = self._doh_check.isChecked()
        servers = ", ".join(x for x in (preset.primary, preset.secondary) if x)
        if QMessageBox.question(
                self, "Change DNS servers",
                f"Set the DNS servers of '{iface}' to {preset.name} ({servers})"
                + (" and turn on DNS-over-HTTPS auto-upgrade" if enable_doh else "") + "?\n\n"
                "Name lookups on this adapter go to these servers from now on. To go back, "
                "use Export Backup first and Restore Backup later. Administrator rights are required.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self._apply_btn.setEnabled(False)
        self._status.setText(f"Applying {preset.name} to '{iface}'...")
        set_role(self._status, "statusInfo")

        def _work(_worker: Worker) -> tuple[bool, str]:
            return dns_privacy.apply_dns_preset(iface, preset, enable_doh=enable_doh)

        def _done(res: tuple[bool, str]) -> None:
            self._apply_btn.setEnabled(True)
            ok, msg = res
            self._status.setText(msg)
            set_role(self._status, "statusSuccess" if ok else "statusError")
            if ok:
                self.refresh()

        def _err(msg: str) -> None:
            self._apply_btn.setEnabled(True)
            self._status.setText(f"Apply failed: {msg}")
            set_role(self._status, "statusError")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)

    def _on_flush_dns(self) -> None:
        self._flush_btn.setEnabled(False)
        self._status.setText("Flushing Windows DNS resolver cache...")
        set_role(self._status, "statusInfo")

        def _work(_worker: Worker) -> tuple[bool, str]:
            return dns_privacy.flush_dns()

        def _done(res: tuple[bool, str]) -> None:
            self._flush_btn.setEnabled(True)
            ok, msg = res
            self._status.setText(msg)
            set_role(self._status, "statusSuccess" if ok else "statusError")

        def _err(msg: str) -> None:
            self._flush_btn.setEnabled(True)
            self._status.setText(f"Flush failed: {msg}")
            set_role(self._status, "statusError")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)

    def _on_test_doh(self) -> None:
        url = self._doh_url_edit.text().strip()
        domain = self._doh_domain_edit.text().strip() or "example.com"
        self._test_doh_btn.setEnabled(False)
        self._doh_test_lbl.setText(f"Querying {url} for {domain}...")
        set_role(self._doh_test_lbl, "statusInfo")

        def _work(_worker: Worker) -> tuple[bool, Optional[float], str]:
            return dns_privacy.test_doh_url(url, domain=domain)

        def _done(res: tuple[bool, Optional[float], str]) -> None:
            self._test_doh_btn.setEnabled(True)
            ok, _rtt, detail = res
            self._doh_test_lbl.setText(detail)
            set_role(self._doh_test_lbl, "statusSuccess" if ok else "statusError")

        def _err(msg: str) -> None:
            self._test_doh_btn.setEnabled(True)
            self._doh_test_lbl.setText(f"DoH test error: {msg}")
            set_role(self._doh_test_lbl, "statusError")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)

    def _on_export_backup(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export DNS Backup", "dns_backup.json", "JSON Files (*.json)"
        )
        if not path:
            return
        try:
            payload = dns_privacy.export_dns_backup()
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(payload)
            self._status.setText(f"DNS backup exported to {path}")
            set_role(self._status, "statusSuccess")
        except OSError as exc:
            self._status.setText(f"Export failed: {exc}")
            set_role(self._status, "statusError")

    def _on_restore_backup(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Restore DNS Backup", "", "JSON Files (*.json)"
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                content = fh.read()
        except OSError as exc:
            self._status.setText(f"Could not read backup file: {exc}")
            set_role(self._status, "statusError")
            return

        self._restore_btn.setEnabled(False)
        self._status.setText("Restoring DNS configuration from backup...")
        set_role(self._status, "statusInfo")

        def _work(_worker: Worker) -> tuple[bool, str]:
            return dns_privacy.restore_dns_backup(content)

        def _done(res: tuple[bool, str]) -> None:
            self._restore_btn.setEnabled(True)
            ok, msg = res
            self._status.setText(msg)
            set_role(self._status, "statusSuccess" if ok else "statusError")
            if ok:
                self.refresh()

        def _err(msg: str) -> None:
            self._restore_btn.setEnabled(True)
            self._status.setText(f"Restore failed: {msg}")
            set_role(self._status, "statusError")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)


# ---------------------------------------------------------------------------
# Sub-tab 2: Record Inspector & Propagation
# ---------------------------------------------------------------------------

class _RecordInspectorTab(QWidget):
    """nslookup record inspector and 6-resolver parallel propagation checker."""

    def __init__(self, module: "DnsPrivacyModule", parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._module = module
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(8)

        card = QFrame()
        card.setObjectName("secPanelCard")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(10, 8, 10, 8)
        c_lay.setSpacing(6)

        title = QLabel("DNS Record Inspector & 6-Resolver Propagation Check")
        title.setObjectName("secCardTitle")
        c_lay.addWidget(title)

        row = QHBoxLayout()
        row.setSpacing(6)
        self._domain_edit = QLineEdit("example.com")
        self._domain_edit.setPlaceholderText("Domain (e.g. example.com)")
        self._type_combo = QComboBox()
        self._type_combo.addItems(["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA", "PTR", "SRV", "CAA"])
        self._server_edit = QLineEdit()
        self._server_edit.setPlaceholderText("Optional DNS server (e.g. 1.1.1.1)")

        self._lookup_btn = QPushButton("Lookup Record")
        self._lookup_btn.setObjectName("secPrimaryBtn")
        self._lookup_btn.clicked.connect(self._on_lookup)

        self._prop_btn = QPushButton("Check Propagation (6 Resolvers)")
        self._prop_btn.setObjectName("compactBtn")
        self._prop_btn.clicked.connect(self._on_propagation)

        row.addWidget(QLabel("Domain:"))
        row.addWidget(self._domain_edit, 2)
        row.addWidget(QLabel("Type:"))
        row.addWidget(self._type_combo)
        row.addWidget(QLabel("Server:"))
        row.addWidget(self._server_edit, 1)
        row.addWidget(self._lookup_btn)
        row.addWidget(self._prop_btn)
        c_lay.addLayout(row)

        self._status = QLabel("Enter a domain and choose Lookup Record or Check Propagation.")
        set_role(self._status, "muted")
        c_lay.addWidget(self._status)
        root.addWidget(card)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self._prop_table = _make_table(
            ["Resolver", "Server IP", "Status", "RTT (ms)", "Answers"],
            stretch=(4,),
            content=(0, 1, 2, 3),
        )
        splitter.addWidget(self._prop_table)

        self._raw_output = QPlainTextEdit()
        self._raw_output.setObjectName("detailPane")
        self._raw_output.setReadOnly(True)
        self._raw_output.setPlaceholderText("nslookup raw output will appear here...")
        splitter.addWidget(self._raw_output)

        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter, 1)

    def _on_lookup(self) -> None:
        domain = self._domain_edit.text().strip()
        rtype = self._type_combo.currentText()
        server = self._server_edit.text().strip()
        if not domain:
            self._status.setText("Enter a domain name first.")
            set_role(self._status, "statusWarning")
            return

        self._lookup_btn.setEnabled(False)
        self._status.setText(f"Running nslookup -type={rtype} {domain}...")
        set_role(self._status, "statusInfo")

        def _work(_worker: Worker) -> tuple[bool, str, float]:
            return dns_privacy.dns_record_lookup(domain, rtype, server)

        def _done(res: tuple[bool, str, float]) -> None:
            self._lookup_btn.setEnabled(True)
            ok, output, elapsed = res
            self._raw_output.setPlainText(output)
            self._status.setText(
                f"Lookup {'succeeded' if ok else 'failed'} for {domain} ({rtype}) in {elapsed:.1f} ms."
            )
            set_role(self._status, "statusSuccess" if ok else "statusError")

        def _err(msg: str) -> None:
            self._lookup_btn.setEnabled(True)
            self._status.setText(f"Lookup error: {msg}")
            set_role(self._status, "statusError")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)

    def _on_propagation(self) -> None:
        domain = self._domain_edit.text().strip()
        rtype = self._type_combo.currentText()
        if not domain:
            self._status.setText("Enter a domain name first.")
            set_role(self._status, "statusWarning")
            return

        self._prop_btn.setEnabled(False)
        self._status.setText(f"Checking {rtype} propagation for {domain} across 6 resolvers...")
        set_role(self._status, "statusInfo")

        def _work(_worker: Worker) -> List[dict]:
            return dns_privacy.check_dns_propagation(domain, rtype)

        def _done(rows: List[dict]) -> None:
            self._prop_btn.setEnabled(True)
            self._prop_table.setRowCount(len(rows))
            ok_count = 0
            for idx, item in enumerate(rows):
                ok = bool(item.get("ok"))
                if ok:
                    ok_count += 1
                self._prop_table.setItem(idx, 0, centered_item(item.get("resolver", "")))
                self._prop_table.setItem(idx, 1, centered_item(item.get("ip", "")))
                self._prop_table.setItem(idx, 2, centered_item("OK" if ok else "Failed"))
                self._prop_table.setItem(idx, 3, centered_item(f"{item.get('rtt_ms', 0.0):.1f}"))
                answers_txt = ", ".join(item.get("answers") or []) or "—"
                self._prop_table.setItem(idx, 4, centered_item(answers_txt))

            self._status.setText(
                f"Propagation check complete: {ok_count}/{len(rows)} resolvers returned {rtype} records."
            )
            role = "statusSuccess" if ok_count == len(rows) else (
                "statusWarning" if ok_count > 0 else "statusError"
            )
            set_role(self._status, role)

        def _err(msg: str) -> None:
            self._prop_btn.setEnabled(True)
            self._status.setText(f"Propagation check error: {msg}")
            set_role(self._status, "statusError")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)


# ---------------------------------------------------------------------------
# Sub-tab 3: Privacy, Hijack & RDAP
# ---------------------------------------------------------------------------

class _PrivacyRdapTab(QWidget):
    """LLMNR hardening toggle, sinkhole/hijack audit, and RDAP lookup."""

    def __init__(self, module: "DnsPrivacyModule", parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._module = module
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(8)

        # LLMNR Hardening card
        llmnr_card = QFrame()
        llmnr_card.setObjectName("secPanelCard")
        l_lay = QVBoxLayout(llmnr_card)
        l_lay.setContentsMargins(10, 8, 10, 8)
        l_lay.setSpacing(6)

        l_row = QHBoxLayout()
        l_title = QLabel("LLMNR Multicast Name Resolution Policy")
        l_title.setObjectName("secCardTitle")
        l_row.addWidget(l_title)
        l_row.addStretch(1)
        self._llmnr_status_lbl = QLabel("Status: Checking...")
        set_role(self._llmnr_status_lbl, "muted")
        l_row.addWidget(self._llmnr_status_lbl)

        self._disable_llmnr_btn = QPushButton("Disable LLMNR (Recommended)")
        self._disable_llmnr_btn.setObjectName("compactBtn")
        self._disable_llmnr_btn.clicked.connect(lambda: self._set_llmnr(False))
        l_row.addWidget(self._disable_llmnr_btn)

        self._enable_llmnr_btn = QPushButton("Enable LLMNR")
        self._enable_llmnr_btn.setObjectName("compactBtn")
        self._enable_llmnr_btn.clicked.connect(lambda: self._set_llmnr(True))
        l_row.addWidget(self._enable_llmnr_btn)
        l_lay.addLayout(l_row)

        llmnr_info = QLabel(
            "LLMNR broadcasts unresolved hostnames on your local LAN and is a common vector "
            "for credential/spoofing attacks. Disabling it via EnableMulticast=0 hardens Windows."
        )
        llmnr_info.setObjectName("secInfoStrip")
        llmnr_info.setWordWrap(True)
        l_lay.addWidget(llmnr_info)
        root.addWidget(llmnr_card)

        splitter = QSplitter(Qt.Orientation.Vertical)

        # Sinkhole & Hijack card
        audit_card = QFrame()
        audit_card.setObjectName("secPanelCard")
        a_lay = QVBoxLayout(audit_card)
        a_lay.setContentsMargins(10, 8, 10, 8)
        a_lay.setSpacing(6)

        a_hdr = QHBoxLayout()
        a_title = QLabel("Ad/Telemetry Sinkhole & DNS Hijack Audit")
        a_title.setObjectName("secCardTitle")
        a_hdr.addWidget(a_title)
        a_hdr.addStretch(1)
        self._audit_btn = QPushButton("Run Sinkhole & Hijack Audit")
        self._audit_btn.setObjectName("secPrimaryBtn")
        self._audit_btn.clicked.connect(self._on_run_audit)
        a_hdr.addWidget(self._audit_btn)
        a_lay.addLayout(a_hdr)

        self._audit_summary = QLabel("Click 'Run Sinkhole & Hijack Audit' to test your active DNS resolver.")
        self._audit_summary.setWordWrap(True)
        set_role(self._audit_summary, "muted")
        a_lay.addWidget(self._audit_summary)

        self._sinkhole_table = _make_table(
            ["Test Domain", "Resolved IPs", "Result"],
            stretch=(0, 2),
            content=(1,),
        )
        a_lay.addWidget(self._sinkhole_table, 1)
        splitter.addWidget(audit_card)

        # RDAP card
        rdap_card = QFrame()
        rdap_card.setObjectName("secPanelCard")
        r_lay = QVBoxLayout(rdap_card)
        r_lay.setContentsMargins(10, 8, 10, 8)
        r_lay.setSpacing(6)

        r_hdr = QHBoxLayout()
        r_title = QLabel("RDAP IP & Domain Ownership Inspector")
        r_title.setObjectName("secCardTitle")
        r_hdr.addWidget(r_title)
        r_hdr.addStretch(1)
        self._rdap_input = QLineEdit("1.1.1.1")
        self._rdap_input.setPlaceholderText("IP address or domain (e.g. 1.1.1.1 or example.com)")
        self._rdap_btn = QPushButton("RDAP Lookup")
        self._rdap_btn.setObjectName("secPrimaryBtn")
        self._rdap_btn.clicked.connect(self._on_rdap_lookup)
        r_hdr.addWidget(self._rdap_input, 1)
        r_hdr.addWidget(self._rdap_btn)
        r_lay.addLayout(r_hdr)

        self._rdap_output = QPlainTextEdit()
        self._rdap_output.setObjectName("detailPane")
        self._rdap_output.setReadOnly(True)
        self._rdap_output.setPlaceholderText("RDAP ownership details will appear here...")
        r_lay.addWidget(self._rdap_output, 1)
        splitter.addWidget(rdap_card)

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter, 1)

    def refresh_llmnr(self) -> None:
        def _work(_worker: Worker) -> Optional[bool]:
            return dns_privacy.get_llmnr_status()

        def _done(status: Optional[bool]) -> None:
            if status is False:
                self._llmnr_status_lbl.setText("Status: Disabled (Hardened)")
                set_role(self._llmnr_status_lbl, "statusSuccess")
            elif status is True:
                self._llmnr_status_lbl.setText("Status: Enabled (Default)")
                set_role(self._llmnr_status_lbl, "statusWarning")
            else:
                self._llmnr_status_lbl.setText("Status: Unreadable")
                set_role(self._llmnr_status_lbl, "muted")

        self._module.run_worker(_work, on_result=_done, on_error=lambda _e: None, guard_widget=self)

    def _set_llmnr(self, enable: bool) -> None:
        self._disable_llmnr_btn.setEnabled(False)
        self._enable_llmnr_btn.setEnabled(False)

        def _work(_worker: Worker) -> tuple[bool, str]:
            return dns_privacy.set_llmnr_enabled(enable)

        def _done(res: tuple[bool, str]) -> None:
            self._disable_llmnr_btn.setEnabled(True)
            self._enable_llmnr_btn.setEnabled(True)
            ok, msg = res
            self._llmnr_status_lbl.setText(msg)
            set_role(self._llmnr_status_lbl, "statusSuccess" if ok else "statusError")
            if ok:
                self.refresh_llmnr()

        def _err(msg: str) -> None:
            self._disable_llmnr_btn.setEnabled(True)
            self._enable_llmnr_btn.setEnabled(True)
            self._llmnr_status_lbl.setText(f"Error: {msg}")
            set_role(self._llmnr_status_lbl, "statusError")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)

    def _on_run_audit(self) -> None:
        self._audit_btn.setEnabled(False)
        self._audit_summary.setText("Running sinkhole & hijack audit...")
        set_role(self._audit_summary, "statusInfo")

        def _work(_worker: Worker) -> dict:
            return dns_privacy.check_sinkhole_and_hijack()

        def _done(res: dict) -> None:
            self._audit_btn.setEnabled(True)
            rows = res.get("sinkhole_results", [])
            self._sinkhole_table.setRowCount(len(rows))
            for idx, row in enumerate(rows):
                self._sinkhole_table.setItem(idx, 0, centered_item(row.get("domain", "")))
                ips = ", ".join(row.get("ips") or []) or "NXDOMAIN"
                self._sinkhole_table.setItem(idx, 1, centered_item(ips))
                self._sinkhole_table.setItem(idx, 2, centered_item(row.get("status", "")))

            self._audit_summary.setText(res.get("summary", "Audit complete."))
            if res.get("hijack_suspected"):
                set_role(self._audit_summary, "statusError")
            elif res.get("sinkhole_active"):
                set_role(self._audit_summary, "statusSuccess")
            else:
                set_role(self._audit_summary, "statusWarning")

        def _err(msg: str) -> None:
            self._audit_btn.setEnabled(True)
            self._audit_summary.setText(f"Audit failed: {msg}")
            set_role(self._audit_summary, "statusError")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)

    def _on_rdap_lookup(self) -> None:
        query = self._rdap_input.text().strip()
        if not query:
            self._rdap_output.setPlainText("Enter an IP address or domain name.")
            return
        self._rdap_btn.setEnabled(False)
        self._rdap_output.setPlainText(f"Querying RDAP for {query}...")

        def _work(_worker: Worker) -> tuple[bool, dict, str]:
            return dns_privacy.rdap_lookup(query)

        def _done(res: tuple[bool, dict, str]) -> None:
            self._rdap_btn.setEnabled(True)
            ok, info, err = res
            if not ok:
                self._rdap_output.setPlainText(f"RDAP lookup failed: {err}")
                return
            lines = [
                f"Query:        {info.get('query', '')} ({info.get('kind', '')})",
                f"Name:         {info.get('name', '')}",
                f"Handle:       {info.get('handle', '') or '—'}",
                f"Organization: {info.get('org', '') or '—'}",
                f"Country:      {info.get('country', '') or '—'}",
                f"Status:       {', '.join(info.get('status') or []) or '—'}",
            ]
            if info.get("start_address") or info.get("end_address"):
                lines.append(f"IP Range:     {info.get('start_address', '')} - {info.get('end_address', '')}")
            if info.get("nameservers"):
                lines.append(f"Nameservers:  {', '.join(info['nameservers'])}")
            for action, dt in (info.get("events") or {}).items():
                lines.append(f"Event ({action}): {dt}")
            self._rdap_output.setPlainText("\n".join(lines))

        def _err(msg: str) -> None:
            self._rdap_btn.setEnabled(True)
            self._rdap_output.setPlainText(f"RDAP error: {msg}")

        self._module.run_worker(_work, on_result=_done, on_error=_err, guard_widget=self)


# ---------------------------------------------------------------------------
# Main BaseModule
# ---------------------------------------------------------------------------

class DnsPrivacyModule(BaseModule):
    """DNS & Privacy Pro module with 3 sub-tabs."""

    name = "DNS & Privacy"
    icon = "🔐"
    description = (
        "One-click DNS & DoH switcher, record inspector, propagation check, "
        "hijack/sinkhole test, RDAP, and LLMNR toggle."
    )
    requires_admin = False
    group = ModuleGroup.SYSTEM

    def __init__(self) -> None:
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._tabs: Optional[QTabWidget] = None
        self._switcher_tab: Optional[_DnsSwitcherTab] = None
        self._inspector_tab: Optional[_RecordInspectorTab] = None
        self._privacy_tab: Optional[_PrivacyRdapTab] = None
        self._loaded = False

    def on_start(self, app: Any) -> None:
        self.app = app

    def create_widget(self) -> QWidget:
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self._tabs = QTabWidget()
        self._switcher_tab = _DnsSwitcherTab(self, root)
        self._inspector_tab = _RecordInspectorTab(self, root)
        self._privacy_tab = _PrivacyRdapTab(self, root)

        self._tabs.addTab(self._switcher_tab, "DNS & DoH Switcher")
        self._tabs.addTab(self._inspector_tab, "Record Inspector & Propagation")
        self._tabs.addTab(self._privacy_tab, "Privacy, Hijack & RDAP")

        layout.addWidget(self._tabs)
        from ui.help import pane_help
        pane_help.apply(root, _INTRO, _CONTROLS, _HEADERS, _FIELDS, _TABS)
        self._widget = root
        return root

    def run_worker(
        self,
        fn: Callable[..., Any],
        on_result: Callable[[Any], None],
        on_error: Callable[[str], None],
        guard_widget: Optional[QWidget] = None,
    ) -> Worker:
        """Start a tracked background ``Worker`` with widget lifetime guards."""
        target = guard_widget if guard_widget is not None else self._widget
        w = Worker(fn)
        w.signals.result.connect(
            lambda res: on_result(res) if widget_is_valid(target) else None
        )
        w.signals.error.connect(
            lambda err: on_error(err) if widget_is_valid(target) else None
        )
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)
        return w

    def _cancel_all(self) -> None:
        for w in self._workers:
            w.cancel()
        self._workers.clear()

    def on_activate(self) -> None:
        if not self._loaded and widget_is_valid(self._widget):
            self._loaded = True
            self.refresh_data()

    def on_deactivate(self) -> None:
        self._cancel_all()

    def on_stop(self) -> None:
        self._cancel_all()

    def refresh_data(self) -> None:
        """Refresh visible/cached data safely even if create_widget() was never called."""
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._switcher_tab):
            self._switcher_tab.refresh()
        if widget_is_valid(self._privacy_tab):
            self._privacy_tab.refresh_llmnr()
