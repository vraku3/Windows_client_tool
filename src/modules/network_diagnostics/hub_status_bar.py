"""Global Network Status Bar for the Network Diagnostics hub.

Displays a compact single-row live summary of active adapter + link speed
(flagging 100 Mbps Fast Ethernet fallback in amber), LAN IPv4 + Default
Gateway, primary/secondary DNS servers, and system Proxy state, plus quick
actions for Route Simulator, Copy Summary, and Refresh.

Strictly standalone Windows 10/11 client / workgroup scope.
Zero inline stylesheets — uses shared QSS objectName roles and
`core.table_ui.set_role()`. Never imports `pythoncom` at top-level.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from PyQt6.QtCore import QThreadPool, QTimer
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QWidget,
)

from core.table_ui import set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.network_diagnostics import route_pro
from modules.network_diagnostics.route_sim_dialog import RouteSimulatorDialog

logger = logging.getLogger(__name__)


def format_link_speed(mbps: Optional[float]) -> str:
    """Format a link speed in Mbps into a concise display string."""
    if mbps is None:
        return ""
    try:
        val = float(mbps)
    except (TypeError, ValueError):
        return ""
    if val <= 0:
        return ""
    if val >= 1000.0:
        return f"{val / 1000.0:g} Gbps"
    return f"{val:g} Mbps"


def is_100mbps_link(mbps: Optional[float]) -> bool:
    """True when link speed is negotiated at 100 Mbps (common bad-cable fallback)."""
    if mbps is None:
        return False
    try:
        return abs(float(mbps) - 100.0) < 0.01
    except (TypeError, ValueError):
        return False


def format_summary_line(data: Dict[str, Any]) -> str:
    """Build a crisp single-line network status summary for clipboard export."""
    adapter = str(data.get("adapter_name") or "").strip() or "No active adapter"
    mbps = data.get("link_speed_mbps")
    speed_txt = format_link_speed(mbps)
    if speed_txt:
        warn_tag = " [100 Mbps WARN]" if is_100mbps_link(mbps) else ""
        adapter_part = f"{adapter} ({speed_txt}{warn_tag})"
    else:
        adapter_part = adapter

    lan_ip = str(data.get("lan_ipv4") or "").strip() or "—"
    gw = str(data.get("default_gateway") or "").strip() or "—"

    dns_raw = data.get("dns_servers") or []
    if isinstance(dns_raw, str):
        dns_list = [dns_raw.strip()] if dns_raw.strip() else []
    else:
        dns_list = [str(s).strip() for s in dns_raw if s and str(s).strip()]
    dns_part = ", ".join(dns_list[:2]) if dns_list else "—"

    proxy_part = "Proxy: ON" if bool(data.get("proxy_enabled")) else "Direct"

    return (
        f"Adapter: {adapter_part} | IPv4: {lan_ip} | GW: {gw} | "
        f"DNS: {dns_part} | {proxy_part}"
    )


class HubStatusBar(QFrame):
    """Compact single-row global network status strip for Network Diagnostics."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("secCategoryBar")
        self._workers: List[Worker] = []
        self._last_summary: Dict[str, Any] = {}
        self._summary_text: str = format_summary_line({})
        self._route_dialog: Optional[RouteSimulatorDialog] = None
        self._build_ui()

    def _build_ui(self) -> None:
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 5, 10, 5)
        lay.setSpacing(12)

        self.adapter_label = QLabel("Adapter: —", self)
        set_role(self.adapter_label, "muted")

        self.ip_gw_label = QLabel("IP: —  GW: —", self)
        self.ip_gw_label.setObjectName("mono")

        self.dns_label = QLabel("DNS: —", self)
        self.dns_label.setObjectName("mono")

        self.proxy_label = QLabel("Direct", self)
        set_role(self.proxy_label, "muted")

        lay.addWidget(self.adapter_label)
        lay.addWidget(self.ip_gw_label)
        lay.addWidget(self.dns_label)
        lay.addWidget(self.proxy_label)
        lay.addStretch(1)

        self.route_sim_btn = QPushButton("Route Simulator…", self)
        self.route_sim_btn.setObjectName("compactBtn")
        self.route_sim_btn.setToolTip(
            "Open the IPv4 Route Decision Simulator and Static Route Manager"
        )
        self.route_sim_btn.clicked.connect(self.open_route_simulator)

        self.copy_btn = QPushButton("Copy Summary", self)
        self.copy_btn.setObjectName("compactBtn")
        self.copy_btn.setToolTip("Copy a single-line network status summary to the clipboard")
        self.copy_btn.clicked.connect(self.copy_summary)

        self.refresh_btn = QPushButton("Refresh", self)
        self.refresh_btn.setObjectName("compactBtn")
        self.refresh_btn.setToolTip("Refresh active adapter, IP, gateway, DNS, and proxy status")
        self.refresh_btn.clicked.connect(self.refresh)

        lay.addWidget(self.route_sim_btn)
        lay.addWidget(self.copy_btn)
        lay.addWidget(self.refresh_btn)

    def apply_summary(self, data: Dict[str, Any]) -> None:
        """Render a network summary dictionary from ``route_pro.get_global_network_summary()``."""
        if not widget_is_valid(self):
            return

        summary = dict(data) if isinstance(data, dict) else {}
        self._last_summary = summary
        self._summary_text = format_summary_line(summary)

        # Adapter + Link Speed (warn in amber when negotiated at 100 Mbps)
        adapter = str(summary.get("adapter_name") or "").strip()
        mbps = summary.get("link_speed_mbps")
        speed_txt = format_link_speed(mbps)
        warn_100 = is_100mbps_link(mbps)

        if adapter:
            if speed_txt:
                suffix = f" ({speed_txt} ⚠)" if warn_100 else f" ({speed_txt})"
                self.adapter_label.setText(f"{adapter}{suffix}")
            else:
                self.adapter_label.setText(adapter)

            if warn_100:
                set_role(self.adapter_label, "statusWarning")
                self.adapter_label.setToolTip(
                    "Link speed is negotiated at 100 Mbps — check Ethernet cable, "
                    "switch port, or adapter Speed & Duplex settings."
                )
            else:
                set_role(self.adapter_label, "statusSuccess")
                self.adapter_label.setToolTip(f"Active adapter: {adapter}")
        else:
            self.adapter_label.setText("Adapter: —")
            set_role(self.adapter_label, "muted")
            self.adapter_label.setToolTip("No active IPv4 network adapter detected.")

        # LAN IPv4 + Default Gateway
        lan_ip = str(summary.get("lan_ipv4") or "").strip() or "—"
        gw = str(summary.get("default_gateway") or "").strip() or "—"
        self.ip_gw_label.setText(f"IP: {lan_ip}  GW: {gw}")

        # DNS Servers (first 2)
        dns_raw = summary.get("dns_servers") or []
        if isinstance(dns_raw, str):
            dns_list = [dns_raw.strip()] if dns_raw.strip() else []
        else:
            dns_list = [str(s).strip() for s in dns_raw if s and str(s).strip()]
        dns_display = ", ".join(dns_list[:2]) if dns_list else "—"
        self.dns_label.setText(f"DNS: {dns_display}")
        if len(dns_list) > 2:
            self.dns_label.setToolTip("All DNS servers: " + ", ".join(dns_list))
        else:
            self.dns_label.setToolTip(f"DNS servers: {dns_display}")

        # Proxy badge
        proxy_on = bool(summary.get("proxy_enabled"))
        if proxy_on:
            self.proxy_label.setText("Proxy: ON")
            set_role(self.proxy_label, "statusWarning")
            self.proxy_label.setToolTip("Windows system proxy (WinINET ProxyEnable) is enabled.")
        else:
            self.proxy_label.setText("Direct")
            set_role(self.proxy_label, "statusSuccess")
            self.proxy_label.setToolTip("Direct connection (system proxy disabled).")

    def refresh(self) -> None:
        """Fetch live global network summary on a background Worker."""
        if not widget_is_valid(self):
            return
        self.refresh_btn.setEnabled(False)

        def _work(worker: Worker):
            if worker.is_cancelled:
                return None
            return route_pro.get_global_network_summary()

        w = Worker(_work)
        w.signals.result.connect(self._on_refresh_result)
        w.signals.error.connect(self._on_refresh_error)
        w.signals.finished.connect(self._on_refresh_finished)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_refresh_result(self, data) -> None:
        if not widget_is_valid(self) or data is None:
            return
        self.apply_summary(data)

    def _on_refresh_error(self, message: str) -> None:
        if not widget_is_valid(self):
            return
        logger.warning("HubStatusBar refresh failed: %s", message)
        self.adapter_label.setText("Network status unavailable")
        set_role(self.adapter_label, "statusError")

    def _on_refresh_finished(self) -> None:
        if not widget_is_valid(self):
            return
        self.refresh_btn.setEnabled(True)

    def copy_summary(self) -> str:
        """Copy the crisp 1-line network status summary to the clipboard."""
        text = self._summary_text or format_summary_line(self._last_summary)
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(text)
        if widget_is_valid(self):
            self.copy_btn.setText("Copied!")
            QTimer.singleShot(1500, self._restore_copy_label)
        return text

    def _restore_copy_label(self) -> None:
        if widget_is_valid(self):
            self.copy_btn.setText("Copy Summary")

    def open_route_simulator(self) -> RouteSimulatorDialog:
        """Open the Route Decision Simulator & Static Route Manager dialog."""
        dlg = RouteSimulatorDialog(self)
        self._route_dialog = dlg
        dlg.exec()
        return dlg

    def cancel_all(self) -> None:
        """Cancel all in-flight background workers safely."""
        retire(self._workers)
