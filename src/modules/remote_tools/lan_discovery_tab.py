"""LAN Discovery Pro UI tab: live streaming ping sweep, ARP/OUI vendor lookup, port probe & export."""
from __future__ import annotations

import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Set

from PyQt6.QtCore import Qt, QThreadPool, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QDesktopServices
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.semantic_colors import chrome, semantic
from core.table_ui import NumericSortItem, fit_table, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker
from modules.remote_tools import lan_discovery as ld
from ui.table_style import apply_table_style

logger = logging.getLogger(__name__)

_COL_IP = 0
_COL_STATUS = 1
_COL_HOST = 2
_COL_MAC = 3
_COL_VENDOR = 4
_COL_RTT = 5
_COL_OS = 6
_COL_PORTS = 7
_RESULT_ROLE = int(Qt.ItemDataRole.UserRole) + 1


def _ip_sort_key(ip: str) -> tuple:
    try:
        return tuple(int(p) for p in ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)


def _make_kpi_tile(parent: QWidget, label_text: str, initial: str = "0") -> tuple[QFrame, QLabel]:
    tile = QFrame(parent)
    tile.setObjectName("secKpiTile")
    tile.setFrameShape(QFrame.Shape.NoFrame)
    lay = QVBoxLayout(tile)
    lay.setContentsMargins(12, 8, 12, 8)
    lay.setSpacing(2)
    lbl = QLabel(label_text, tile)
    lbl.setObjectName("secKpiLabel")
    val = QLabel(initial, tile)
    val.setObjectName("secKpiValue")
    lay.addWidget(lbl)
    lay.addWidget(val)
    return tile, val


class LanDiscoveryTab(QWidget):
    """Live streaming LAN Discovery Pro tab (Ping Sweep upgrade)."""

    rdp_requested = pyqtSignal(str)
    ssh_requested = pyqtSignal(str)
    wol_save_requested = pyqtSignal(str, str, str)  # name, mac, ip
    wol_wake_requested = pyqtSignal(str, str)       # mac, ip

    _host_found = pyqtSignal(object)                # PingResult streamed from worker thread

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._workers: List[Worker] = []
        self._active_worker: Optional[Worker] = None
        self._results: List[ld.PingResult] = []
        self._results_by_ip: Dict[str, ld.PingResult] = {}
        self._prev_online_ips: Set[str] = set()
        self._scan_started_at: float = 0.0
        self._scan_total: int = 0
        self._scan_done: int = 0

        self._host_found.connect(self._on_host_result)
        self._build_ui()
        self._refresh_subnets()

    # ------------------------------------------------------------------
    # UI construction (zero inline setStyleSheet calls)
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 6, 0, 0)
        root.setSpacing(8)

        # Top command bar
        bar = QFrame(self)
        bar.setObjectName("secCategoryBar")
        bar.setFrameShape(QFrame.Shape.NoFrame)
        bar_lay = QHBoxLayout(bar)
        bar_lay.setContentsMargins(12, 8, 12, 8)
        bar_lay.setSpacing(8)

        bar_lay.addWidget(QLabel("Subnet:", bar))
        self._subnet_combo = QComboBox(bar)
        self._subnet_combo.setEditable(True)
        self._subnet_combo.setMinimumWidth(185)
        self._subnet_combo.setToolTip("Select a detected local /24 subnet or enter a prefix like 192.168.1")
        bar_lay.addWidget(self._subnet_combo)

        refresh_net_btn = QPushButton("Detect", bar)
        refresh_net_btn.setObjectName("compactBtn")
        refresh_net_btn.setToolTip("Re-detect local IPv4 network interfaces")
        refresh_net_btn.clicked.connect(self._refresh_subnets)
        bar_lay.addWidget(refresh_net_btn)

        bar_lay.addWidget(QLabel("1 –", bar))
        self._range_end = QSpinBox(bar)
        self._range_end.setRange(1, 254)
        self._range_end.setValue(254)
        self._range_end.setToolTip("Last host octet to sweep (1–254)")
        bar_lay.addWidget(self._range_end)

        self._scan_ports_cb = QCheckBox("Scan Ports", bar)
        self._scan_ports_cb.setToolTip("Probe RDP (3389), SSH (22), SMB (445), WinRM (5985), HTTP (80), HTTPS (443)")
        bar_lay.addWidget(self._scan_ports_cb)

        self._sweep_btn = QPushButton("Sweep", bar)
        self._sweep_btn.setObjectName("secPrimaryBtn")
        self._sweep_btn.clicked.connect(self._start_sweep)
        bar_lay.addWidget(self._sweep_btn)

        self._stop_btn = QPushButton("Stop", bar)
        self._stop_btn.setObjectName("compactBtn")
        self._stop_btn.setEnabled(False)
        self._stop_btn.clicked.connect(self.cancel_all)
        bar_lay.addWidget(self._stop_btn)

        self._online_chip = QPushButton("Online only", bar)
        self._online_chip.setObjectName("filterChip")
        self._online_chip.setCheckable(True)
        self._online_chip.setChecked(True)
        self._online_chip.toggled.connect(self._apply_filters)
        bar_lay.addWidget(self._online_chip)

        self._new_chip = QPushButton("New only", bar)
        self._new_chip.setObjectName("filterChip")
        self._new_chip.setCheckable(True)
        self._new_chip.setChecked(False)
        self._new_chip.toggled.connect(self._apply_filters)
        bar_lay.addWidget(self._new_chip)

        bar_lay.addStretch(1)

        self._export_btn = QPushButton("Export", bar)
        self._export_btn.setObjectName("compactBtn")
        export_menu = QMenu(self._export_btn)
        export_menu.addAction("Export CSV...", lambda: self._export_results("csv"))
        export_menu.addAction("Export JSON...", lambda: self._export_results("json"))
        self._export_btn.setMenu(export_menu)
        bar_lay.addWidget(self._export_btn)

        root.addWidget(bar)

        # Progress bar
        self._progress = QProgressBar(self)
        self._progress.setFixedHeight(6)
        self._progress.setTextVisible(False)
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._progress.hide()
        root.addWidget(self._progress)

        # KPI row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        t_online, self._kpi_online = _make_kpi_tile(self, "Online Hosts", "0")
        t_new, self._kpi_new = _make_kpi_tile(self, "New Since Last Scan", "0")
        t_scanned, self._kpi_scanned = _make_kpi_tile(self, "Scanned", "0")
        t_arp, self._kpi_arp = _make_kpi_tile(self, "MAC Resolved", "0")
        for tile in (t_online, t_new, t_scanned, t_arp):
            kpi_row.addWidget(tile, 1)
        root.addLayout(kpi_row)

        # Status strip
        info_strip = QFrame(self)
        info_strip.setObjectName("secInfoStrip")
        info_strip.setFrameShape(QFrame.Shape.NoFrame)
        info_lay = QHBoxLayout(info_strip)
        info_lay.setContentsMargins(12, 6, 12, 6)
        self._status_label = QLabel(
            "Select a local subnet and click Sweep to discover live hosts, MAC vendors, OS hints, and open remote ports.",
            info_strip,
        )
        set_role(self._status_label, "statusInfo")
        self._status_label.setWordWrap(True)
        info_lay.addWidget(self._status_label)
        root.addWidget(info_strip)

        # Results table
        self._table = QTableWidget(0, 8, self)
        self._table.setHorizontalHeaderLabels([
            "IP Address",
            "Status",
            "Hostname",
            "MAC Address",
            "Vendor",
            "Latency",
            "OS Hint",
            "Open Ports",
        ])
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._table.verticalHeader().setVisible(False)
        self._table.setSortingEnabled(True)
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._show_context_menu)
        apply_table_style(self._table, numeric_columns=(_COL_RTT,))
        fit_table(
            self._table,
            stretch=(_COL_HOST, _COL_VENDOR, _COL_PORTS),
            content=(_COL_IP, _COL_STATUS, _COL_MAC, _COL_RTT, _COL_OS),
        )
        root.addWidget(self._table, 1)

    # ------------------------------------------------------------------
    # Subnet detection
    # ------------------------------------------------------------------

    def _refresh_subnets(self) -> None:
        current = self._current_prefix()
        self._subnet_combo.clear()
        subnets = ld.detect_local_subnets()
        for sub in subnets:
            label = f"{sub.prefix}.0/24 ({sub.interface} — {sub.ip})"
            self._subnet_combo.addItem(label, sub.prefix)
        if not subnets:
            self._subnet_combo.addItem("192.168.1", "192.168.1")
        if current:
            idx = self._subnet_combo.findData(current)
            if idx >= 0:
                self._subnet_combo.setCurrentIndex(idx)

    def _current_prefix(self) -> str:
        idx = self._subnet_combo.currentIndex()
        data = self._subnet_combo.itemData(idx) if idx >= 0 else None
        text = self._subnet_combo.currentText().strip()
        if data and text == self._subnet_combo.itemText(idx):
            return str(data).strip().rstrip(".")
        if not text:
            return ""
        # User typed a custom prefix like "192.168.1" or "192.168.1.0/24"
        base = text.split()[0].split("/")[0].rstrip(".")
        parts = base.split(".")
        if len(parts) >= 3:
            return ".".join(parts[:3])
        return base

    # ------------------------------------------------------------------
    # Sweep execution
    # ------------------------------------------------------------------

    def _start_sweep(self) -> None:
        prefix = self._current_prefix()
        parts = prefix.split(".")
        if len(parts) != 3 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            self._status_label.setText(f"Invalid subnet prefix: {prefix!r}. Expected format like 192.168.1.")
            set_role(self._status_label, "statusError")
            return

        # Save previous online IPs for diffing before clearing
        if self._results:
            self._prev_online_ips = {r.ip for r in self._results if r.alive}

        self.cancel_all()

        end_host = self._range_end.value()
        scan_ports = self._scan_ports_cb.isChecked()
        prev_ips = set(self._prev_online_ips)

        self._results.clear()
        self._results_by_ip.clear()
        self._table.setRowCount(0)
        self._scan_total = end_host
        self._scan_done = 0
        self._scan_started_at = time.monotonic()
        self._update_kpis()

        self._sweep_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._progress.setRange(0, end_host)
        self._progress.setValue(0)
        self._progress.show()
        self._status_label.setText(f"Sweeping {prefix}.1 – {prefix}.{end_host}...")
        set_role(self._status_label, "statusInfo")

        def _run_sweep(worker: Worker) -> List[ld.PingResult]:
            ips = [f"{prefix}.{i}" for i in range(1, end_host + 1)]
            arp_initial = ld.read_arp_table()
            collected: List[ld.PingResult] = []

            def _probe_one(ip: str) -> Optional[ld.PingResult]:
                if worker.is_cancelled:
                    return None
                res = ld.ping_with_metrics(ip, timeout_ms=450)
                if worker.is_cancelled:
                    return None
                if res.alive:
                    res.hostname = ld.resolve_hostname(ip)
                    mac = arp_initial.get(ip, "")
                    if mac:
                        res.mac = mac
                        res.vendor = ld.lookup_oui_vendor(mac)
                    if scan_ports and not worker.is_cancelled:
                        res.open_ports = ld.probe_remote_ports(ip)
                    res.is_new = bool(prev_ips) and (ip not in prev_ips)
                return res

            with ThreadPoolExecutor(max_workers=32) as pool:
                futures = [pool.submit(_probe_one, ip) for ip in ips]
                for fut in as_completed(futures):
                    if worker.is_cancelled:
                        break
                    res = fut.result()
                    if res is not None:
                        collected.append(res)
                        self._host_found.emit(res)

            if worker.is_cancelled:
                return collected

            # Second ARP pass to catch MACs populated by the ping sweep itself
            arp_after = ld.read_arp_table()
            for res in collected:
                if res.alive and not res.mac:
                    mac = arp_after.get(res.ip, "")
                    if mac:
                        res.mac = mac
                        res.vendor = ld.lookup_oui_vendor(mac)
                        self._host_found.emit(res)

            if prev_ips:
                ld.diff_lan_scans(prev_ips, collected)
            return collected

        w = Worker(_run_sweep)
        w.signals.result.connect(lambda res, wk=w: self._on_sweep_done(wk, res))
        w.signals.error.connect(lambda err, wk=w: self._on_sweep_error(wk, err))
        w.signals.cancelled.connect(lambda wk=w: self._on_sweep_cancelled(wk))
        self._active_worker = w
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_host_result(self, res: ld.PingResult) -> None:
        if not widget_is_valid(self):
            return
        is_update = res.ip in self._results_by_ip
        self._results_by_ip[res.ip] = res
        if not is_update:
            self._results.append(res)
            self._scan_done += 1
            self._progress.setValue(min(self._scan_done, self._scan_total))
            self._upsert_table_row(res)
        else:
            self._upsert_table_row(res)
        self._update_kpis()

    def _on_sweep_done(self, worker: Worker, _results: List[ld.PingResult]) -> None:
        if not widget_is_valid(self) or worker is not self._active_worker:
            return
        self._sweep_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._progress.hide()
        elapsed = time.monotonic() - self._scan_started_at
        online = sum(1 for r in self._results if r.alive)
        new_count = sum(1 for r in self._results if r.is_new)
        extra = f" ({new_count} new)" if new_count else ""
        self._status_label.setText(
            f"Sweep complete in {elapsed:.1f}s — {online} online host(s){extra} out of {len(self._results)} scanned."
        )
        set_role(self._status_label, "statusSuccess" if online else "statusInfo")
        self._apply_filters()
        self._update_kpis()

    def _on_sweep_error(self, worker: Worker, err: str) -> None:
        if not widget_is_valid(self) or worker is not self._active_worker:
            return
        self._sweep_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._progress.hide()
        self._status_label.setText(f"Sweep failed: {err}")
        set_role(self._status_label, "statusError")

    def _on_sweep_cancelled(self, worker: Worker) -> None:
        if not widget_is_valid(self) or worker is not self._active_worker:
            return
        self._sweep_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._progress.hide()
        online = sum(1 for r in self._results if r.alive)
        self._status_label.setText(f"Sweep stopped — {online} online host(s) discovered so far.")
        set_role(self._status_label, "statusWarning")

    # ------------------------------------------------------------------
    # Table rendering & filtering
    # ------------------------------------------------------------------

    def _row_visible(self, res: ld.PingResult) -> bool:
        if self._online_chip.isChecked() and not res.alive:
            return False
        if self._new_chip.isChecked() and not res.is_new:
            return False
        return True

    def _find_row_by_ip(self, ip: str) -> int:
        for row in range(self._table.rowCount()):
            item = self._table.item(row, _COL_IP)
            if item is not None and item.text() == ip:
                return row
        return -1

    def _upsert_table_row(self, res: ld.PingResult) -> None:
        sorting = self._table.isSortingEnabled()
        self._table.setSortingEnabled(False)
        try:
            row = self._find_row_by_ip(res.ip)
            if row < 0:
                row = self._table.rowCount()
                self._table.insertRow(row)

            ip_item = NumericSortItem(res.ip, _ip_sort_key(res.ip))
            ip_item.setData(_RESULT_ROLE, res)
            self._table.setItem(row, _COL_IP, ip_item)

            if res.alive:
                status_text = "Online (New)" if res.is_new else "Online"
                status_item = QTableWidgetItem(status_text)
                status_item.setForeground(QColor(semantic("info" if res.is_new else "success")))
            else:
                status_item = QTableWidgetItem("Offline")
                status_item.setForeground(QColor(chrome("text_muted")))
            self._table.setItem(row, _COL_STATUS, status_item)

            self._table.setItem(row, _COL_HOST, QTableWidgetItem(res.hostname or "—"))
            self._table.setItem(row, _COL_MAC, QTableWidgetItem(res.mac or "—"))
            self._table.setItem(row, _COL_VENDOR, QTableWidgetItem(res.vendor or "—"))

            if res.rtt_ms is not None:
                rtt_text = "<1 ms" if res.rtt_ms < 1.0 else f"{res.rtt_ms:g} ms"
                rtt_item = NumericSortItem(rtt_text, res.rtt_ms)
            else:
                rtt_item = NumericSortItem("—", float("inf"))
            self._table.setItem(row, _COL_RTT, rtt_item)

            self._table.setItem(row, _COL_OS, QTableWidgetItem(res.os_hint or "—"))
            ports_text = ", ".join(str(p) for p in res.open_ports) if res.open_ports else "—"
            self._table.setItem(row, _COL_PORTS, QTableWidgetItem(ports_text))
        finally:
            self._table.setSortingEnabled(sorting)
        self._apply_filters()

    def _apply_filters(self) -> None:
        for row in range(self._table.rowCount()):
            item = self._table.item(row, _COL_IP)
            res = item.data(_RESULT_ROLE) if item is not None else None
            if isinstance(res, ld.PingResult):
                self._table.setRowHidden(row, not self._row_visible(res))

    def _update_kpis(self) -> None:
        online = sum(1 for r in self._results if r.alive)
        new_count = sum(1 for r in self._results if r.is_new)
        mac_count = sum(1 for r in self._results if r.mac)
        self._kpi_online.setText(str(online))
        self._kpi_new.setText(str(new_count))
        self._kpi_scanned.setText(f"{self._scan_done}/{self._scan_total}" if self._scan_total else "0")
        self._kpi_arp.setText(str(mac_count))

    # ------------------------------------------------------------------
    # Context menu & export
    # ------------------------------------------------------------------

    def _selected_result(self) -> Optional[ld.PingResult]:
        rows = self._table.selectionModel().selectedRows() if self._table.selectionModel() else []
        if not rows:
            return None
        item = self._table.item(rows[0].row(), _COL_IP)
        if item is None:
            return None
        res = item.data(_RESULT_ROLE)
        return res if isinstance(res, ld.PingResult) else None

    def _show_context_menu(self, pos) -> None:
        item = self._table.itemAt(pos)
        if item is None:
            return
        self._table.selectRow(item.row())
        res = self._selected_result()
        if res is None:
            return

        menu = QMenu(self)
        menu.addAction("Connect RDP", lambda: self.rdp_requested.emit(res.ip))
        menu.addAction("Connect SSH", lambda: self.ssh_requested.emit(res.ip))
        menu.addAction(f"Open SMB (\\\\{res.ip})", lambda: self._open_smb(res.ip))
        menu.addAction(f"Open in Browser (http://{res.ip})", lambda: QDesktopServices.openUrl(QUrl(f"http://{res.ip}")))
        menu.addSeparator()

        wol_wake = menu.addAction("Send Wake-on-LAN", lambda: self.wol_wake_requested.emit(res.mac, res.ip))
        wol_wake.setEnabled(bool(res.mac))
        wol_save = menu.addAction(
            "Save to WoL Bookmarks",
            lambda: self.wol_save_requested.emit(res.hostname or res.ip, res.mac, res.ip),
        )
        wol_save.setEnabled(bool(res.mac))

        menu.addSeparator()
        menu.addAction("Copy IP", lambda: self._copy_text(res.ip))
        copy_mac = menu.addAction("Copy MAC", lambda: self._copy_text(res.mac))
        copy_mac.setEnabled(bool(res.mac))

        menu.exec(self._table.viewport().mapToGlobal(pos))

    @staticmethod
    def _open_smb(ip: str) -> None:
        try:
            os.startfile(f"\\\\{ip}")
        except OSError as exc:
            logger.warning("Could not open SMB share \\\\%s: %s", ip, exc)

    @staticmethod
    def _copy_text(text: str) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(text)

    def _export_results(self, fmt: str) -> None:
        if not self._results:
            self._status_label.setText("No scan results to export yet.")
            set_role(self._status_label, "statusWarning")
            return
        ext = "csv" if fmt == "csv" else "json"
        filt = "CSV Files (*.csv)" if ext == "csv" else "JSON Files (*.json)"
        path, _ = QFileDialog.getSaveFileName(self, f"Export LAN Discovery ({ext.upper()})", f"lan_scan.{ext}", filt)
        if not path:
            return
        content = ld.export_lan_csv(self._results) if ext == "csv" else ld.export_lan_json(self._results)
        try:
            Path(path).write_text(content, encoding="utf-8")
            self._status_label.setText(f"Exported {len(self._results)} host(s) to {path}")
            set_role(self._status_label, "statusSuccess")
        except OSError as exc:
            self._status_label.setText(f"Export failed: {exc}")
            set_role(self._status_label, "statusError")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def cancel_all(self) -> None:
        """Cancel all active background sweep workers."""
        for w in self._workers:
            w.cancel()
        self._workers.clear()
        self._active_worker = None
        if widget_is_valid(self):
            self._sweep_btn.setEnabled(True)
            self._stop_btn.setEnabled(False)
            self._progress.hide()
