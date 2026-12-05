"""Socket Forensics & Live Port Auditor UI module.

Thin PyQt6 shell over `socket_forensics.py` providing:
- Top KPI strip (ESTABLISHED, LISTEN, TIME_WAIT, Exposed 0.0.0.0, Ephemeral %)
- Filter bar (search box, Port Conflict Resolver finder, and filter chips)
- Action toolbar (Refresh, Take Snapshot, Kill TCP Conn, Block Process FW, Export CSV/JSON)
- Sortable live socket table with risk badges and snapshot diff highlighting

Strict rules:
- ZERO inline `setStyleSheet()` calls.
- Uses existing QSS objectNames and `core.table_ui.set_role`.
- Guards all async callbacks with `core.widget_life.widget_is_valid`.
- Cancels/retires workers in `on_deactivate()` and `on_stop()`.
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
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

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.table_ui import NumericSortItem, centered_item, fit_table, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.network_diagnostics import socket_forensics as engine
from modules.network_diagnostics.socket_forensics import SocketEntry

logger = logging.getLogger(__name__)

_ENTRY_ROLE = int(Qt.ItemDataRole.UserRole) + 1

_INTRO = ("List every live TCP and UDP socket with the process that owns it, and flag listeners open "
          "to every network, connections to internet addresses and programs running from a Temp folder. "
          "Reading changes nothing; Kill TCP Conn and Block Process FW change the PC and ask first.")
_CONTROLS = {
    "Refresh": "Read the live socket table again. Changes nothing.",
    "Export CSV": "Save the rows the filters leave visible to a CSV file.",
    "Export JSON": "Save the rows the filters leave visible to a JSON file.",
    "Search process, IP, state, or path": "Show only sockets whose process, address, state or path contains this text.",
    "Port finder (e.g. 443)": "Show only sockets using this local or remote port, to find what holds a port.",
    "Established": "Show only TCP connections that are open right now.",
    "Listening": "Show only sockets waiting for incoming connections.",
    "External": "Show only connections whose remote address is a public internet address.",
    "Suspicious": "Show only sockets owned by a program that runs from a Temp folder.",
    "New Only": "Show only sockets that appeared after the last Take Snapshot.",
}
_HEADERS = {
    "Proto": "TCP or UDP, IPv4 or IPv6.",
    "Local IP": "Address on this PC. 0.0.0.0 or :: means every network interface.",
    "Local Port": "Port on this PC.",
    "Remote IP": "The other end of the connection; empty for a listener or UDP.",
    "Remote Port": "Port at the other end.",
    "State": "TCP state (ESTABLISHED, LISTEN, TIME_WAIT...). UDP has none.",
    "PID": "Process id that owns the socket. Windows reuses ids after a process ends.",
    "Process": "Name of the owning process; blank when Windows refused to say.",
    "Flags": "Why the row is flagged: exposed listener, external peer, Temp-folder program, new since snapshot.",
    "Executable Path": "Full path of the owning program; blank when it could not be read.",
}


def _make_kpi_tile(label_text: str, value_text: str = "—") -> Tuple[QFrame, QLabel]:
    tile = QFrame()
    tile.setObjectName("secKpiTile")
    lay = QVBoxLayout(tile)
    lay.setContentsMargins(10, 8, 10, 8)
    lay.setSpacing(2)
    lbl = QLabel(label_text)
    lbl.setObjectName("secKpiLabel")
    val = QLabel(value_text)
    val.setObjectName("secKpiValue")
    lay.addWidget(lbl)
    lay.addWidget(val)
    return tile, val


def _make_filter_chip(text: str) -> QPushButton:
    btn = QPushButton(text)
    btn.setObjectName("filterChip")
    btn.setCheckable(True)
    return btn


class SocketForensicsModule(BaseModule):
    """Live TCP/UDP socket forensics, port auditor, and connection control."""

    name = "Socket Forensics"
    icon = "🔎"
    description = (
        "Live TCP/UDP socket forensics, port conflict resolver, TCP connection "
        "killer, firewall process block, ephemeral port meter, and snapshot diff."
    )
    requires_admin = False
    group = ModuleGroup.SYSTEM

    def __init__(self) -> None:
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._loaded: bool = False
        self._entries: List[SocketEntry] = []
        self._visible_entries: List[SocketEntry] = []
        self._baseline_keys: Optional[Set[Tuple[str, str, int, str, int, int]]] = None
        self._ephemeral_info: Dict[str, Any] = {}

        # KPI labels
        self._kpi_established: Optional[QLabel] = None
        self._kpi_listen: Optional[QLabel] = None
        self._kpi_time_wait: Optional[QLabel] = None
        self._kpi_exposed: Optional[QLabel] = None
        self._kpi_ephemeral: Optional[QLabel] = None

        # Controls
        self._search_edit: Optional[QLineEdit] = None
        self._port_edit: Optional[QLineEdit] = None
        self._chip_established: Optional[QPushButton] = None
        self._chip_listening: Optional[QPushButton] = None
        self._chip_external: Optional[QPushButton] = None
        self._chip_suspicious: Optional[QPushButton] = None
        self._chip_new_only: Optional[QPushButton] = None

        self._btn_refresh: Optional[QPushButton] = None
        self._btn_snapshot: Optional[QPushButton] = None
        self._btn_kill: Optional[QPushButton] = None
        self._btn_block_fw: Optional[QPushButton] = None
        self._btn_export_csv: Optional[QPushButton] = None
        self._btn_export_json: Optional[QPushButton] = None

        self._status_lbl: Optional[QLabel] = None
        self._table: Optional[QTableWidget] = None

    def on_start(self, app: Any) -> None:
        self.app = app

    def create_widget(self) -> QWidget:
        root = QWidget()
        lay = QVBoxLayout(root)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(10)

        # --- Top KPI strip ---
        kpi_bar = QFrame()
        kpi_bar.setObjectName("secCategoryBar")
        kpi_lay = QHBoxLayout(kpi_bar)
        kpi_lay.setContentsMargins(8, 6, 8, 6)
        kpi_lay.setSpacing(8)

        tile_est, self._kpi_established = _make_kpi_tile("ESTABLISHED")
        tile_lis, self._kpi_listen = _make_kpi_tile("LISTEN")
        tile_tw, self._kpi_time_wait = _make_kpi_tile("TIME_WAIT")
        tile_exp, self._kpi_exposed = _make_kpi_tile("Exposed 0.0.0.0")
        tile_eph, self._kpi_ephemeral = _make_kpi_tile("Ephemeral %")

        for tile in (tile_est, tile_lis, tile_tw, tile_exp, tile_eph):
            kpi_lay.addWidget(tile, 1)
        lay.addWidget(kpi_bar)

        # --- Toolbar ---
        toolbar_row = QHBoxLayout()
        toolbar_row.setSpacing(6)

        self._btn_refresh = QPushButton("Refresh")
        self._btn_refresh.setObjectName("secPrimaryBtn")
        self._btn_refresh.clicked.connect(self.refresh_data)

        self._btn_snapshot = QPushButton("Take Snapshot")
        self._btn_snapshot.setObjectName("compactBtn")
        self._btn_snapshot.setToolTip(
            "Capture current sockets as baseline; future refreshes flag newly opened sockets."
        )
        self._btn_snapshot.clicked.connect(self._on_take_snapshot)

        self._btn_kill = QPushButton("Kill TCP Conn")
        self._btn_kill.setObjectName("compactBtn")
        self._btn_kill.setToolTip("Terminate the selected IPv4 TCP connection (requires Administrator).")
        self._btn_kill.clicked.connect(self._on_kill_selected)

        self._btn_block_fw = QPushButton("Block Process FW")
        self._btn_block_fw.setObjectName("compactBtn")
        self._btn_block_fw.setToolTip("Add an outbound Windows Firewall block rule for the selected process.")
        self._btn_block_fw.clicked.connect(self._on_block_selected_fw)

        self._btn_export_csv = QPushButton("Export CSV")
        self._btn_export_csv.setObjectName("compactBtn")
        self._btn_export_csv.clicked.connect(self._on_export_csv)

        self._btn_export_json = QPushButton("Export JSON")
        self._btn_export_json.setObjectName("compactBtn")
        self._btn_export_json.clicked.connect(self._on_export_json)

        toolbar_row.addWidget(self._btn_refresh)
        toolbar_row.addWidget(self._btn_snapshot)
        toolbar_row.addWidget(self._btn_kill)
        toolbar_row.addWidget(self._btn_block_fw)
        toolbar_row.addStretch(1)
        toolbar_row.addWidget(self._btn_export_csv)
        toolbar_row.addWidget(self._btn_export_json)
        lay.addLayout(toolbar_row)

        # --- Filter bar ---
        filter_card = QFrame()
        filter_card.setObjectName("secPanelCard")
        filter_lay = QHBoxLayout(filter_card)
        filter_lay.setContentsMargins(10, 8, 10, 8)
        filter_lay.setSpacing(6)

        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText("Search process, IP, state, or path...")
        self._search_edit.textChanged.connect(self._apply_filters)

        self._port_edit = QLineEdit()
        self._port_edit.setPlaceholderText("Port finder (e.g. 443)")
        self._port_edit.setMaximumWidth(150)
        self._port_edit.textChanged.connect(self._apply_filters)

        self._chip_established = _make_filter_chip("Established")
        self._chip_listening = _make_filter_chip("Listening")
        self._chip_external = _make_filter_chip("External")
        self._chip_suspicious = _make_filter_chip("Suspicious")
        self._chip_new_only = _make_filter_chip("New Only")

        for chip in (
            self._chip_established,
            self._chip_listening,
            self._chip_external,
            self._chip_suspicious,
            self._chip_new_only,
        ):
            chip.toggled.connect(self._apply_filters)

        filter_lay.addWidget(self._search_edit, 2)
        filter_lay.addWidget(self._port_edit)
        filter_lay.addWidget(self._chip_established)
        filter_lay.addWidget(self._chip_listening)
        filter_lay.addWidget(self._chip_external)
        filter_lay.addWidget(self._chip_suspicious)
        filter_lay.addWidget(self._chip_new_only)
        lay.addWidget(filter_card)

        # --- Info / Status strip ---
        strip = QFrame()
        strip.setObjectName("secInfoStrip")
        strip_lay = QHBoxLayout(strip)
        strip_lay.setContentsMargins(10, 6, 10, 6)
        self._status_lbl = QLabel("Ready — click Refresh to enumerate live TCP/UDP sockets.")
        set_role(self._status_lbl, "muted")
        strip_lay.addWidget(self._status_lbl, 1)
        lay.addWidget(strip)

        # --- Socket Table ---
        table_card = QFrame()
        table_card.setObjectName("secPanelCard")
        table_lay = QVBoxLayout(table_card)
        table_lay.setContentsMargins(10, 8, 10, 8)
        table_lay.setSpacing(6)

        hdr = QLabel("Live TCP / UDP Sockets")
        hdr.setObjectName("secCardTitle")
        table_lay.addWidget(hdr)

        self._table = QTableWidget(0, 10)
        self._table.setHorizontalHeaderLabels([
            "Proto",
            "Local IP",
            "Local Port",
            "Remote IP",
            "Remote Port",
            "State",
            "PID",
            "Process",
            "Flags",
            "Executable Path",
        ])
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSortingEnabled(True)
        self._table.verticalHeader().setVisible(False)
        fit_table(self._table, stretch=(7, 9), content=(0, 2, 4, 5, 6, 8))

        table_lay.addWidget(self._table, 1)
        lay.addWidget(table_card, 1)

        from ui.help import pane_help
        pane_help.apply(root, _INTRO, _CONTROLS, _HEADERS)
        self._widget = root
        return root

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_activate(self) -> None:
        if not self._loaded:
            self._loaded = True
            self.refresh_data()

    def on_deactivate(self) -> None:
        retire(self._workers)

    def on_stop(self) -> None:
        retire(self._workers)

    # ------------------------------------------------------------------
    # Worker helper
    # ------------------------------------------------------------------

    def _start_worker(
        self,
        fn: Callable[..., Any],
        on_result: Callable[[Any], None],
        on_error: Callable[[str], None],
    ) -> None:
        w = Worker(fn)
        w.signals.result.connect(on_result)
        w.signals.error.connect(on_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    # ------------------------------------------------------------------
    # Data refresh
    # ------------------------------------------------------------------

    def refresh_data(self) -> None:
        """Refresh live sockets & ephemeral port usage. Safe if widget not built."""
        if not widget_is_valid(self._widget):
            return

        self._set_status("Scanning live TCP/UDP sockets...", "statusInfo")
        if widget_is_valid(self._btn_refresh):
            self._btn_refresh.setEnabled(False)

        def _work(worker: Worker) -> Tuple[List[SocketEntry], Dict[str, Any]]:
            if worker.is_cancelled:
                return ([], {})
            entries = engine.snapshot_sockets()
            if worker.is_cancelled:
                return ([], {})
            ephemeral = engine.get_ephemeral_port_usage(entries)
            return (entries, ephemeral)

        self._start_worker(_work, self._on_refresh_done, self._on_worker_error)

    def _on_refresh_done(self, payload: Tuple[List[SocketEntry], Dict[str, Any]]) -> None:
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._btn_refresh):
            self._btn_refresh.setEnabled(True)

        entries, ephemeral = payload
        if self._baseline_keys is not None:
            engine.diff_socket_snapshots(self._baseline_keys, entries)

        self._entries = entries
        self._ephemeral_info = ephemeral or {}
        self._update_kpis()
        self._apply_filters()

        new_count = sum(1 for e in entries if e.is_new)
        extra = f" ({new_count} new since snapshot)" if self._baseline_keys is not None else ""
        self._set_status(
            f"Loaded {len(entries)} sockets — showing {len(self._visible_entries)}{extra}.",
            "statusSuccess",
        )

    def _on_worker_error(self, message: str) -> None:
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._btn_refresh):
            self._btn_refresh.setEnabled(True)
        self._set_status(f"Error: {message}", "statusError")

    # ------------------------------------------------------------------
    # KPIs & Filtering
    # ------------------------------------------------------------------

    def _set_status(self, text: str, role: str = "muted") -> None:
        if widget_is_valid(self._status_lbl):
            self._status_lbl.setText(text)
            set_role(self._status_lbl, role)

    def _update_kpis(self) -> None:
        summary = engine.summarize_socket_states(self._entries)
        if widget_is_valid(self._kpi_established):
            self._kpi_established.setText(str(summary["ESTABLISHED"]))
        if widget_is_valid(self._kpi_listen):
            self._kpi_listen.setText(str(summary["LISTEN"]))
        if widget_is_valid(self._kpi_time_wait):
            self._kpi_time_wait.setText(str(summary["TIME_WAIT"]))
        if widget_is_valid(self._kpi_exposed):
            self._kpi_exposed.setText(str(summary["exposed"]))
        if widget_is_valid(self._kpi_ephemeral):
            pct = self._ephemeral_info.get("pct", 0.0)
            used = self._ephemeral_info.get("used", 0)
            count = self._ephemeral_info.get("count", engine.DEFAULT_EPHEMERAL_COUNT)
            self._kpi_ephemeral.setText(f"{pct:.1f}% ({used}/{count})")

    def _apply_filters(self) -> None:
        if not widget_is_valid(self._table):
            return

        query = (self._search_edit.text().strip().lower() if widget_is_valid(self._search_edit) else "")
        port_text = (self._port_edit.text().strip() if widget_is_valid(self._port_edit) else "")

        pool = list(self._entries)
        if port_text.isdigit():
            pool = engine.find_port_holders(int(port_text), pool)

        want_est = bool(self._chip_established and self._chip_established.isChecked())
        want_lis = bool(self._chip_listening and self._chip_listening.isChecked())
        want_ext = bool(self._chip_external and self._chip_external.isChecked())
        want_sus = bool(self._chip_suspicious and self._chip_suspicious.isChecked())
        want_new = bool(self._chip_new_only and self._chip_new_only.isChecked())

        filtered: List[SocketEntry] = []
        for entry in pool:
            if want_est and entry.state != "ESTABLISHED":
                continue
            if want_lis and entry.state != "LISTEN":
                continue
            if want_ext and not entry.is_external:
                continue
            if want_sus and not entry.suspicious_path:
                continue
            if want_new and not entry.is_new:
                continue
            if query:
                haystack = (
                    f"{entry.proto} {entry.local_ip}:{entry.local_port} "
                    f"{entry.remote_ip}:{entry.remote_port} {entry.state} "
                    f"{entry.pid} {entry.process_name} {entry.exe_path}"
                ).lower()
                if query not in haystack:
                    continue
            filtered.append(entry)

        self._visible_entries = filtered
        self._populate_table(filtered)

    def _populate_table(self, entries: List[SocketEntry]) -> None:
        table = self._table
        if not widget_is_valid(table):
            return

        was_sorting = table.isSortingEnabled()
        table.setSortingEnabled(False)
        table.setRowCount(len(entries))

        for row, entry in enumerate(entries):
            proto_item = centered_item(entry.proto, sortable=True)
            proto_item.setData(_ENTRY_ROLE, entry)

            local_ip_item = centered_item(entry.local_ip or "—", sortable=True)
            local_port_item = NumericSortItem(str(entry.local_port), entry.local_port)
            local_port_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            remote_ip_item = centered_item(entry.remote_ip or "—", sortable=True)
            remote_port_text = str(entry.remote_port) if entry.remote_port else "—"
            remote_port_item = NumericSortItem(remote_port_text, entry.remote_port)
            remote_port_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            state_item = centered_item(entry.state or ("UDP" if entry.proto == "UDP" else "—"), sortable=True)
            pid_item = NumericSortItem(str(entry.pid), entry.pid)
            pid_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            proc_item = QTableWidgetItem(entry.process_name or "—")

            flags: List[str] = []
            if entry.is_new:
                flags.append("NEW")
            if entry.exposed_all_interfaces:
                flags.append("EXPOSED")
            if entry.is_external:
                flags.append("EXT")
            if entry.suspicious_path:
                flags.append("TEMP")
            flags_item = centered_item(" | ".join(flags) if flags else "—", sortable=True)

            path_item = QTableWidgetItem(entry.exe_path or "")

            table.setItem(row, 0, proto_item)
            table.setItem(row, 1, local_ip_item)
            table.setItem(row, 2, local_port_item)
            table.setItem(row, 3, remote_ip_item)
            table.setItem(row, 4, remote_port_item)
            table.setItem(row, 5, state_item)
            table.setItem(row, 6, pid_item)
            table.setItem(row, 7, proc_item)
            table.setItem(row, 8, flags_item)
            table.setItem(row, 9, path_item)

        table.setSortingEnabled(was_sorting)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def _selected_entry(self) -> Optional[SocketEntry]:
        if not widget_is_valid(self._table):
            return None
        row = self._table.currentRow()
        if row < 0:
            return None
        item = self._table.item(row, 0)
        if item is None:
            return None
        entry = item.data(_ENTRY_ROLE)
        return entry if isinstance(entry, SocketEntry) else None

    def _on_take_snapshot(self) -> None:
        self._baseline_keys = {e.snapshot_key() for e in self._entries}
        for e in self._entries:
            e.is_new = False
        self._apply_filters()
        self._set_status(
            f"Baseline snapshot captured ({len(self._baseline_keys)} sockets). "
            "Next Refresh will highlight newly opened connections.",
            "statusInfo",
        )

    def _on_kill_selected(self) -> None:
        entry = self._selected_entry()
        if entry is None:
            self._set_status("Select a TCP connection row first.", "statusWarning")
            return
        if entry.proto != "TCP":
            self._set_status("Only active IPv4 TCP connections can be terminated via SetTcpEntry.", "statusWarning")
            return
        if not entry.remote_ip or entry.remote_port <= 0:
            self._set_status("Listening sockets without a remote peer cannot be killed via SetTcpEntry.", "statusWarning")
            return

        reply = QMessageBox.question(
            self._widget,
            "Terminate TCP Connection",
            f"Terminate TCP connection?\n\n"
            f"Process: {entry.process_name or 'Unknown'} (PID {entry.pid})\n"
            f"Local: {entry.local_ip}:{entry.local_port}\n"
            f"Remote: {entry.remote_ip}:{entry.remote_port}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        def _work(worker: Worker) -> Tuple[bool, str]:
            if worker.is_cancelled:
                return (False, "Cancelled.")
            return engine.kill_tcp_connection(
                entry.local_ip,
                entry.local_port,
                entry.remote_ip,
                entry.remote_port,
            )

        def _done(res: Tuple[bool, str]) -> None:
            if not widget_is_valid(self._widget):
                return
            ok, msg = res
            self._set_status(msg, "statusSuccess" if ok else "statusError")
            if ok:
                self.refresh_data()

        self._start_worker(_work, _done, self._on_worker_error)

    def _on_block_selected_fw(self) -> None:
        entry = self._selected_entry()
        if entry is None:
            self._set_status("Select a socket row first.", "statusWarning")
            return
        if not entry.exe_path:
            self._set_status(
                f"Executable path is unavailable for PID {entry.pid} ({entry.process_name or 'Unknown'}).",
                "statusWarning",
            )
            return

        reply = QMessageBox.question(
            self._widget,
            "Block Process Outbound Firewall",
            f"Create an outbound Windows Firewall BLOCK rule for:\n\n"
            f"Process: {entry.process_name or 'Unknown'} (PID {entry.pid})\n"
            f"Path: {entry.exe_path}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        def _work(worker: Worker) -> Tuple[bool, str]:
            if worker.is_cancelled:
                return (False, "Cancelled.")
            return engine.block_process_outbound_firewall(entry.exe_path)

        def _done(res: Tuple[bool, str]) -> None:
            if not widget_is_valid(self._widget):
                return
            ok, msg = res
            self._set_status(msg, "statusSuccess" if ok else "statusError")

        self._start_worker(_work, _done, self._on_worker_error)

    def _on_export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self._widget,
            "Export Sockets to CSV",
            "socket_forensics.csv",
            "CSV Files (*.csv);;All Files (*)",
        )
        if not path:
            return
        try:
            data = engine.export_sockets_csv(self._visible_entries)
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(data)
            self._set_status(f"Exported {len(self._visible_entries)} sockets to {path}.", "statusSuccess")
        except OSError as exc:
            self._set_status(f"Failed to export CSV: {exc}", "statusError")

    def _on_export_json(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self._widget,
            "Export Sockets to JSON",
            "socket_forensics.json",
            "JSON Files (*.json);;All Files (*)",
        )
        if not path:
            return
        try:
            data = engine.export_sockets_json(self._visible_entries)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data)
            self._set_status(f"Exported {len(self._visible_entries)} sockets to {path}.", "statusSuccess")
        except OSError as exc:
            self._set_status(f"Failed to export JSON: {exc}", "statusError")
