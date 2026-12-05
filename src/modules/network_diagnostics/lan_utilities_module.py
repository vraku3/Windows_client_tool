"""LAN Utilities UI module — thin PyQt6 shell over `lan_utilities.py`.

Four sub-tabs:
1. Quick LAN File Share — temporary read-only HTTP server with live access log.
2. Wi-Fi Keys & QR — saved Wi-Fi profile keys + WIFI QR payload & ASCII block.
3. Snapshot & Diff — capture/save/load/diff local network configuration snapshots.
4. UPnP, NTP & Summary — SSDP IGD router discovery, SNTP clock check, Markdown summary.

Strict rules:
- ZERO inline `setStyleSheet()` calls.
- Uses existing QSS objectNames and `core.table_ui.set_role`.
- Guards all async callbacks with `core.widget_life.widget_is_valid`.
- Stops any running HTTP server and cancels workers in `on_deactivate()` & `on_stop()`.
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from PyQt6.QtCore import Qt, QThreadPool, pyqtSignal
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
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
from core.worker import Worker, retire
from modules.network_diagnostics import lan_utilities as engine

logger = logging.getLogger(__name__)


_INTRO = ("Small LAN tools: share a file or folder over HTTP for a while, read the keys of saved Wi-Fi "
          "networks, compare the network setup before and after a change, find UPnP routers, check the "
          "clock against an NTP server and copy a short diagnostic summary. Only Start Share opens anything "
          "to the network, and only until you stop it.")
_TABS = {
    "Quick LAN File Share": "Serve one file or folder read-only over HTTP on this network until you press Stop Share.",
    "Wi-Fi Keys & QR": "Read the saved Wi-Fi profiles and their keys (netsh wlan), and build a Wi-Fi QR payload. Reads only.",
    "Snapshot & Diff": "Record adapters, addresses, listening ports, proxy and the hosts file, then compare two records.",
    "UPnP, NTP & Summary": "Find UPnP routers, measure this PC's clock offset and copy a Markdown network summary. Reads only.",
}
_CONTROLS = {
    "Choose File...": "Pick a single file to share.",
    "Choose Folder...": "Pick a folder to share; its files can be listed and downloaded, not changed.",
    "Select a file or folder to share over your LAN...": "The file or folder Start Share serves.",
    "All LAN Interfaces (0.0.0.0)": "Where the share listens: every network on this PC, or only this PC (127.0.0.1).",
    "Start Share": "Start a temporary read-only HTTP server for the chosen file or folder. Anyone who can reach this PC "
                   "on that port can download it; there is no password. Windows Firewall may ask to allow it.",
    "Stop Share": "Stop the HTTP server. Leaving this pane stops it too.",
    "Copy URL": "Copy the address other devices open to download the share.",
    "Clear Log": "Clear the list of requests shown. The share keeps running.",
    "Scan Wi-Fi Profiles": "Read the Wi-Fi networks saved on this PC with netsh, including their keys where Windows allows it.",
    "Copy Password": "Copy the selected network's Wi-Fi key to the clipboard.",
    "Copy QR Payload": "Copy the WIFI:... text a phone camera reads to join the selected network.",
    "Capture Baseline": "Record the network setup now, as the 'before' side of a comparison.",
    "Capture After": "Record the network setup again, as the 'after' side.",
    "Compare": "List what changed between the baseline and the after record.",
    "Save Baseline JSON...": "Save the baseline to a JSON file, to compare against later.",
    "Load Baseline JSON...": "Load a baseline saved earlier from a JSON file.",
    "Discover Routers (SSDP)": "Send one SSDP search to 239.255.255.250:1900 and list the UPnP routers that answer.",
    "NTP server hostname (e.g. pool.ntp.org)": "NTP server to compare this PC's clock with.",
    "Check Clock Offset": "Ask the NTP server for the time over UDP 123 and show how far this PC's clock is off. The clock is not changed.",
    "Generate Summary": "Build a short Markdown summary of this PC's network setup.",
    "Copy Markdown": "Copy the generated summary to the clipboard.",
}
_FIELDS = {
    "_port_spin": "Port the share listens on. 0 picks a free port automatically.",
    "_ntp_server": "NTP server to compare this PC's clock with.",
}
_HEADERS = {
    "IP": "Address of the device that answered.",
    "Server": "Server text the device reported (vendor, firmware, UPnP version).",
    "Location": "URL of the device's UPnP description.",
    "USN": "The device's unique UPnP service name.",
    "SSID": "Name of the saved Wi-Fi network.",
    "Auth": "Authentication type, such as WPA2-Personal or WPA3-Personal.",
    "Cipher": "Encryption cipher, such as CCMP (AES).",
    "Key": "Whether Windows holds a key for this network (Present / Absent).",
    "Password": "The saved key in clear text, as netsh shows it. Protected when Windows did not reveal it.",
}


def _copy_to_clipboard(text: str) -> None:
    cb = QGuiApplication.clipboard()
    if cb is not None:
        cb.setText(text)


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


def _make_panel_card(title: str) -> Tuple[QFrame, QVBoxLayout]:
    card = QFrame()
    card.setObjectName("secPanelCard")
    lay = QVBoxLayout(card)
    lay.setContentsMargins(12, 10, 12, 10)
    lay.setSpacing(8)
    hdr = QLabel(title)
    hdr.setObjectName("secCardTitle")
    lay.addWidget(hdr)
    return card, lay


# ---------------------------------------------------------------------------
# Tab 1: Quick LAN File Share
# ---------------------------------------------------------------------------

class _FileShareTab(QWidget):
    _access_signal = pyqtSignal(str, str, str, int)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._server: Optional[engine.LocalFileShareServer] = None
        self._access_signal.connect(self._append_access_line)
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(10)

        card, card_lay = _make_panel_card("Temporary Read-Only HTTP File Share")

        # Path picker row
        path_row = QHBoxLayout()
        self._path_edit = QLineEdit()
        self._path_edit.setPlaceholderText("Select a file or folder to share over your LAN...")
        self._btn_file = QPushButton("Choose File...")
        self._btn_file.setObjectName("compactBtn")
        self._btn_file.clicked.connect(self._pick_file)
        self._btn_dir = QPushButton("Choose Folder...")
        self._btn_dir.setObjectName("compactBtn")
        self._btn_dir.clicked.connect(self._pick_folder)
        path_row.addWidget(self._path_edit, 1)
        path_row.addWidget(self._btn_file)
        path_row.addWidget(self._btn_dir)
        card_lay.addLayout(path_row)

        # Bind / Port / Action row
        ctrl_row = QHBoxLayout()
        ctrl_row.addWidget(QLabel("Bind:"))
        self._bind_combo = QComboBox()
        self._bind_combo.addItem("All LAN Interfaces (0.0.0.0)", "0.0.0.0")
        self._bind_combo.addItem("Localhost Only (127.0.0.1)", "127.0.0.1")
        ctrl_row.addWidget(self._bind_combo)

        ctrl_row.addWidget(QLabel("Port (0 = Auto):"))
        self._port_spin = QSpinBox()
        self._port_spin.setRange(0, 65535)
        self._port_spin.setValue(0)
        ctrl_row.addWidget(self._port_spin)

        self._btn_start = QPushButton("Start Share")
        self._btn_start.setObjectName("secPrimaryBtn")
        self._btn_start.clicked.connect(self._start_share)

        self._btn_stop = QPushButton("Stop Share")
        self._btn_stop.setObjectName("compactBtn")
        self._btn_stop.setEnabled(False)
        self._btn_stop.clicked.connect(self.stop_share)

        self._btn_copy = QPushButton("Copy URL")
        self._btn_copy.setObjectName("compactBtn")
        self._btn_copy.setEnabled(False)
        self._btn_copy.clicked.connect(self._copy_url)

        ctrl_row.addWidget(self._btn_start)
        ctrl_row.addWidget(self._btn_stop)
        ctrl_row.addWidget(self._btn_copy)
        ctrl_row.addStretch(1)
        card_lay.addLayout(ctrl_row)

        # Status strip
        strip = QFrame()
        strip.setObjectName("secInfoStrip")
        strip_lay = QHBoxLayout(strip)
        strip_lay.setContentsMargins(10, 6, 10, 6)
        self._status_lbl = QLabel("Idle — select a file or folder and click Start Share.")
        set_role(self._status_lbl, "muted")
        self._status_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        strip_lay.addWidget(self._status_lbl, 1)
        card_lay.addWidget(strip)

        root.addWidget(card)

        # Live access log
        log_card, log_lay = _make_panel_card("Live Access Log")
        log_hdr_row = QHBoxLayout()
        self._log_count_lbl = QLabel("0 requests")
        set_role(self._log_count_lbl, "muted")
        btn_clear_log = QPushButton("Clear Log")
        btn_clear_log.setObjectName("compactBtn")
        btn_clear_log.clicked.connect(self._clear_log)
        log_hdr_row.addWidget(self._log_count_lbl)
        log_hdr_row.addStretch(1)
        log_hdr_row.addWidget(btn_clear_log)
        log_lay.addLayout(log_hdr_row)

        self._log_view = QPlainTextEdit()
        self._log_view.setObjectName("mono")
        self._log_view.setReadOnly(True)
        self._log_view.setPlaceholderText("Incoming HTTP requests will appear here...")
        log_lay.addWidget(self._log_view, 1)
        root.addWidget(log_card, 1)
        self._request_count = 0

    def _pick_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose File to Share")
        if path:
            self._path_edit.setText(path)

    def _pick_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Choose Folder to Share")
        if path:
            self._path_edit.setText(path)

    def _start_share(self) -> None:
        target = self._path_edit.text().strip()
        if not target:
            self._status_lbl.setText("Please choose a file or folder first.")
            set_role(self._status_lbl, "statusWarning")
            return

        self.stop_share()
        bind_ip = str(self._bind_combo.currentData() or "0.0.0.0")
        port = int(self._port_spin.value())

        def on_access(ts: str, client_ip: str, req_path: str, status: int) -> None:
            if widget_is_valid(self):
                self._access_signal.emit(ts, client_ip, req_path, status)

        try:
            srv = engine.LocalFileShareServer(
                target_path=target,
                bind_ip=bind_ip,
                port=port,
                on_access=on_access,
            )
            url = srv.start()
        except Exception as exc:
            self._status_lbl.setText(f"Failed to start share: {exc}")
            set_role(self._status_lbl, "statusError")
            return

        self._server = srv
        self._status_lbl.setText(f"Serving read-only at: {url}")
        set_role(self._status_lbl, "statusSuccess")
        self._btn_start.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self._btn_copy.setEnabled(True)

    def stop_share(self) -> None:
        if self._server is not None:
            try:
                self._server.stop()
            except Exception:
                logger.debug("Error stopping file share server", exc_info=True)
            self._server = None
        if widget_is_valid(self):
            self._btn_start.setEnabled(True)
            self._btn_stop.setEnabled(False)
            self._btn_copy.setEnabled(False)
            self._status_lbl.setText("Share stopped.")
            set_role(self._status_lbl, "muted")

    def _copy_url(self) -> None:
        if self._server is not None and self._server.url:
            _copy_to_clipboard(self._server.url)
            self._status_lbl.setText(f"Copied URL: {self._server.url}")
            set_role(self._status_lbl, "statusInfo")

    def _append_access_line(self, ts: str, client_ip: str, path: str, status: int) -> None:
        if not widget_is_valid(self):
            return
        self._request_count += 1
        self._log_count_lbl.setText(f"{self._request_count} request(s)")
        self._log_view.appendPlainText(f"[{ts}] {client_ip} -> {path}  (HTTP {status})")

    def _clear_log(self) -> None:
        self._request_count = 0
        self._log_count_lbl.setText("0 requests")
        self._log_view.clear()


# ---------------------------------------------------------------------------
# Tab 2: Wi-Fi Keys & QR
# ---------------------------------------------------------------------------

class _WifiQrTab(QWidget):
    def __init__(self, run_worker: Callable[[Callable[..., Any], Callable[[Any], None], Callable[[str], None]], None], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._run_worker = run_worker
        self._profiles: List[Dict[str, str]] = []
        self._current_payload: str = ""
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(10)

        bar = QFrame()
        bar.setObjectName("secCategoryBar")
        bar_lay = QHBoxLayout(bar)
        bar_lay.setContentsMargins(8, 6, 8, 6)

        self._btn_scan = QPushButton("Scan Wi-Fi Profiles")
        self._btn_scan.setObjectName("secPrimaryBtn")
        self._btn_scan.clicked.connect(self.scan_profiles)

        self._btn_copy_pwd = QPushButton("Copy Password")
        self._btn_copy_pwd.setObjectName("compactBtn")
        self._btn_copy_pwd.setEnabled(False)
        self._btn_copy_pwd.clicked.connect(self._copy_password)

        self._btn_copy_qr = QPushButton("Copy QR Payload")
        self._btn_copy_qr.setObjectName("compactBtn")
        self._btn_copy_qr.setEnabled(False)
        self._btn_copy_qr.clicked.connect(self._copy_qr_payload)

        self._status_lbl = QLabel("Click Scan Wi-Fi Profiles to read saved Windows WLAN profiles.")
        set_role(self._status_lbl, "muted")

        bar_lay.addWidget(self._btn_scan)
        bar_lay.addWidget(self._btn_copy_pwd)
        bar_lay.addWidget(self._btn_copy_qr)
        bar_lay.addWidget(self._status_lbl, 1)
        root.addWidget(bar)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        self._table = QTableWidget(0, 5)
        self._table.setHorizontalHeaderLabels(["SSID", "Auth", "Cipher", "Key", "Password"])
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        fit_table(self._table, stretch=[0, 4], content=[1, 2, 3])
        self._table.itemSelectionChanged.connect(self._on_selection_changed)
        splitter.addWidget(self._table)

        qr_card, qr_lay = _make_panel_card("Wi-Fi QR Payload & Preview")
        self._qr_text = QPlainTextEdit()
        self._qr_text.setObjectName("mono")
        self._qr_text.setReadOnly(True)
        self._qr_text.setPlaceholderText("Select a Wi-Fi profile to generate its QR payload...")
        qr_lay.addWidget(self._qr_text, 1)
        splitter.addWidget(qr_card)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)

        root.addWidget(splitter, 1)

    def scan_profiles(self) -> None:
        self._btn_scan.setEnabled(False)
        self._status_lbl.setText("Scanning saved Wi-Fi profiles...")
        set_role(self._status_lbl, "statusInfo")

        def work(worker: Worker) -> List[Dict[str, str]]:
            if worker.is_cancelled:
                return []
            return engine.list_wifi_profiles_with_keys()

        def on_done(profiles: List[Dict[str, str]]) -> None:
            if not widget_is_valid(self):
                return
            self._btn_scan.setEnabled(True)
            self._profiles = profiles or []
            self._populate_table()
            if self._profiles:
                self._status_lbl.setText(f"Found {len(self._profiles)} saved Wi-Fi profile(s).")
                set_role(self._status_lbl, "statusSuccess")
            else:
                self._status_lbl.setText("No saved Wi-Fi profiles found (or WLAN service unavailable).")
                set_role(self._status_lbl, "statusWarning")

        def on_error(err: str) -> None:
            if not widget_is_valid(self):
                return
            self._btn_scan.setEnabled(True)
            self._status_lbl.setText(f"Wi-Fi scan failed: {err}")
            set_role(self._status_lbl, "statusError")

        self._run_worker(work, on_done, on_error)

    def _populate_table(self) -> None:
        self._table.setRowCount(len(self._profiles))
        for row, prof in enumerate(self._profiles):
            self._table.setItem(row, 0, centered_item(prof.get("ssid", "")))
            self._table.setItem(row, 1, centered_item(prof.get("auth", "")))
            self._table.setItem(row, 2, centered_item(prof.get("cipher", "")))
            self._table.setItem(row, 3, centered_item(prof.get("security_key", "")))
            pwd = prof.get("password", "")
            self._table.setItem(row, 4, centered_item(pwd if pwd else "(none / protected)"))
        self._qr_text.clear()
        self._current_payload = ""
        self._btn_copy_pwd.setEnabled(False)
        self._btn_copy_qr.setEnabled(False)

    def _selected_profile(self) -> Optional[Dict[str, str]]:
        row = self._table.currentRow()
        if 0 <= row < len(self._profiles):
            return self._profiles[row]
        return None

    def _on_selection_changed(self) -> None:
        prof = self._selected_profile()
        if prof is None:
            self._btn_copy_pwd.setEnabled(False)
            self._btn_copy_qr.setEnabled(False)
            self._current_payload = ""
            self._qr_text.clear()
            return

        payload = engine.build_wifi_qr_payload(
            ssid=prof.get("ssid", ""),
            password=prof.get("password", ""),
            auth=prof.get("qr_auth", "WPA"),
        )
        self._current_payload = payload
        ascii_art = engine.render_simple_qr_ascii(payload)
        self._qr_text.setPlainText(f"Payload:\n{payload}\n\n{ascii_art}")
        self._btn_copy_pwd.setEnabled(bool(prof.get("password")))
        self._btn_copy_qr.setEnabled(True)

    def _copy_password(self) -> None:
        prof = self._selected_profile()
        if prof and prof.get("password"):
            _copy_to_clipboard(prof["password"])
            self._status_lbl.setText(f"Copied password for '{prof.get('ssid', '')}'.")
            set_role(self._status_lbl, "statusInfo")

    def _copy_qr_payload(self) -> None:
        if self._current_payload:
            _copy_to_clipboard(self._current_payload)
            self._status_lbl.setText("Copied WIFI QR payload to clipboard.")
            set_role(self._status_lbl, "statusInfo")


# ---------------------------------------------------------------------------
# Tab 3: Snapshot & Diff
# ---------------------------------------------------------------------------

class _SnapshotDiffTab(QWidget):
    def __init__(self, run_worker: Callable[[Callable[..., Any], Callable[[Any], None], Callable[[str], None]], None], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._run_worker = run_worker
        self._before: Optional[Dict[str, Any]] = None
        self._after: Optional[Dict[str, Any]] = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(10)

        # KPI strip
        kpi_row = QHBoxLayout()
        t1, self._kpi_before = _make_kpi_tile("Baseline Snapshot", "Not captured")
        t2, self._kpi_after = _make_kpi_tile("After Snapshot", "Not captured")
        t3, self._kpi_changes = _make_kpi_tile("Detected Changes", "—")
        kpi_row.addWidget(t1)
        kpi_row.addWidget(t2)
        kpi_row.addWidget(t3)
        root.addLayout(kpi_row)

        # Action bar
        bar = QFrame()
        bar.setObjectName("secCategoryBar")
        bar_lay = QHBoxLayout(bar)
        bar_lay.setContentsMargins(8, 6, 8, 6)

        self._btn_before = QPushButton("Capture Baseline")
        self._btn_before.setObjectName("secPrimaryBtn")
        self._btn_before.clicked.connect(lambda: self._capture(slot="before"))

        self._btn_after = QPushButton("Capture After")
        self._btn_after.setObjectName("compactBtn")
        self._btn_after.clicked.connect(lambda: self._capture(slot="after"))

        self._btn_diff = QPushButton("Compare")
        self._btn_diff.setObjectName("compactBtn")
        self._btn_diff.clicked.connect(self._compare)

        self._btn_save = QPushButton("Save Baseline JSON...")
        self._btn_save.setObjectName("compactBtn")
        self._btn_save.clicked.connect(self._save_before)

        self._btn_load = QPushButton("Load Baseline JSON...")
        self._btn_load.setObjectName("compactBtn")
        self._btn_load.clicked.connect(self._load_before)

        bar_lay.addWidget(self._btn_before)
        bar_lay.addWidget(self._btn_after)
        bar_lay.addWidget(self._btn_diff)
        bar_lay.addWidget(self._btn_save)
        bar_lay.addWidget(self._btn_load)
        bar_lay.addStretch(1)
        root.addWidget(bar)

        self._status_lbl = QLabel("Capture a baseline snapshot, make network changes, then capture After and Compare.")
        set_role(self._status_lbl, "muted")
        root.addWidget(self._status_lbl)

        self._diff_view = QPlainTextEdit()
        self._diff_view.setObjectName("detailPane")
        self._diff_view.setReadOnly(True)
        self._diff_view.setPlaceholderText("Snapshot diff results will appear here...")
        root.addWidget(self._diff_view, 1)

    def _capture(self, slot: str) -> None:
        self._btn_before.setEnabled(False)
        self._btn_after.setEnabled(False)
        self._status_lbl.setText(f"Capturing {slot} network snapshot...")
        set_role(self._status_lbl, "statusInfo")

        def work(worker: Worker) -> Dict[str, Any]:
            if worker.is_cancelled:
                return {}
            return engine.capture_network_snapshot()

        def on_done(snap: Dict[str, Any]) -> None:
            if not widget_is_valid(self):
                return
            self._btn_before.setEnabled(True)
            self._btn_after.setEnabled(True)
            if not snap:
                return
            ts = snap.get("timestamp", "captured")
            if slot == "before":
                self._before = snap
                self._kpi_before.setText(ts)
            else:
                self._after = snap
                self._kpi_after.setText(ts)
            self._status_lbl.setText(f"Captured {slot} snapshot ({len(snap.get('adapters', {}))} adapters).")
            set_role(self._status_lbl, "statusSuccess")
            if self._before is not None and self._after is not None:
                self._compare()

        def on_error(err: str) -> None:
            if not widget_is_valid(self):
                return
            self._btn_before.setEnabled(True)
            self._btn_after.setEnabled(True)
            self._status_lbl.setText(f"Snapshot capture failed: {err}")
            set_role(self._status_lbl, "statusError")

        self._run_worker(work, on_done, on_error)

    def _compare(self) -> None:
        if self._before is None or self._after is None:
            self._status_lbl.setText("Capture or load both Baseline and After snapshots first.")
            set_role(self._status_lbl, "statusWarning")
            return
        changes = engine.diff_network_snapshots(self._before, self._after)
        self._kpi_changes.setText(str(len(changes)))
        if not changes:
            self._diff_view.setPlainText("No differences detected between Baseline and After snapshots.")
            self._status_lbl.setText("Snapshots match — 0 changes.")
            set_role(self._status_lbl, "statusSuccess")
        else:
            lines = [f"- {c}" for c in changes]
            self._diff_view.setPlainText("\n".join(lines))
            self._status_lbl.setText(f"Detected {len(changes)} change(s).")
            set_role(self._status_lbl, "statusWarning")

    def _save_before(self) -> None:
        snap = self._before or self._after
        if snap is None:
            self._status_lbl.setText("No snapshot captured yet to save.")
            set_role(self._status_lbl, "statusWarning")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save Network Snapshot", "network_snapshot.json", "JSON (*.json)")
        if not path:
            return
        try:
            engine.save_snapshot(snap, path)
            self._status_lbl.setText(f"Saved snapshot to {path}")
            set_role(self._status_lbl, "statusSuccess")
        except Exception as exc:
            self._status_lbl.setText(f"Failed to save snapshot: {exc}")
            set_role(self._status_lbl, "statusError")

    def _load_before(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Load Baseline Snapshot", "", "JSON (*.json)")
        if not path:
            return
        try:
            snap = engine.load_snapshot(path)
            self._before = snap
            self._kpi_before.setText(str(snap.get("timestamp", "loaded")))
            self._status_lbl.setText(f"Loaded baseline snapshot from {path}")
            set_role(self._status_lbl, "statusSuccess")
        except Exception as exc:
            self._status_lbl.setText(f"Failed to load snapshot: {exc}")
            set_role(self._status_lbl, "statusError")


# ---------------------------------------------------------------------------
# Tab 4: UPnP, NTP & Diagnostic Summary
# ---------------------------------------------------------------------------

class _UpnpNtpSummaryTab(QWidget):
    def __init__(self, run_worker: Callable[[Callable[..., Any], Callable[[Any], None], Callable[[str], None]], None], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._run_worker = run_worker
        self._last_ntp_note: str = ""
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(10)

        # Card 1: UPnP IGD Discovery
        upnp_card, upnp_lay = _make_panel_card("UPnP Internet Gateway Device (IGD) Discovery")
        upnp_bar = QHBoxLayout()
        self._btn_upnp = QPushButton("Discover Routers (SSDP)")
        self._btn_upnp.setObjectName("secPrimaryBtn")
        self._btn_upnp.clicked.connect(self._discover_upnp)
        self._upnp_status = QLabel("Sends SSDP M-SEARCH to 239.255.255.250:1900.")
        set_role(self._upnp_status, "muted")
        upnp_bar.addWidget(self._btn_upnp)
        upnp_bar.addWidget(self._upnp_status, 1)
        upnp_lay.addLayout(upnp_bar)

        self._upnp_table = QTableWidget(0, 4)
        self._upnp_table.setHorizontalHeaderLabels(["IP", "Server", "Location", "USN"])
        self._upnp_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._upnp_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._upnp_table.verticalHeader().setVisible(False)
        fit_table(self._upnp_table, stretch=[1, 2], content=[0, 3])
        upnp_lay.addWidget(self._upnp_table)
        root.addWidget(upnp_card)

        # Card 2: NTP Precision Check
        ntp_card, ntp_lay = _make_panel_card("NTP Clock Offset Check (SNTP UDP:123)")
        ntp_bar = QHBoxLayout()
        self._ntp_server = QLineEdit("pool.ntp.org")
        self._ntp_server.setPlaceholderText("NTP server hostname (e.g. pool.ntp.org)")
        self._btn_ntp = QPushButton("Check Clock Offset")
        self._btn_ntp.setObjectName("compactBtn")
        self._btn_ntp.clicked.connect(self._check_ntp)
        self._ntp_status = QLabel("Not checked yet.")
        set_role(self._ntp_status, "muted")
        ntp_bar.addWidget(self._ntp_server, 1)
        ntp_bar.addWidget(self._btn_ntp)
        ntp_bar.addWidget(self._ntp_status, 2)
        ntp_lay.addLayout(ntp_bar)
        root.addWidget(ntp_card)

        # Card 3: One-Click Diagnostic Markdown Summary
        sum_card, sum_lay = _make_panel_card("One-Click Diagnostic Markdown Summary")
        sum_bar = QHBoxLayout()
        self._btn_gen = QPushButton("Generate Summary")
        self._btn_gen.setObjectName("secPrimaryBtn")
        self._btn_gen.clicked.connect(self._generate_summary)
        self._btn_copy_md = QPushButton("Copy Markdown")
        self._btn_copy_md.setObjectName("compactBtn")
        self._btn_copy_md.setEnabled(False)
        self._btn_copy_md.clicked.connect(self._copy_summary)
        self._sum_status = QLabel("Generates an 8–12 line Markdown block ready for Discord/chat.")
        set_role(self._sum_status, "muted")
        sum_bar.addWidget(self._btn_gen)
        sum_bar.addWidget(self._btn_copy_md)
        sum_bar.addWidget(self._sum_status, 1)
        sum_lay.addLayout(sum_bar)

        self._summary_view = QPlainTextEdit()
        self._summary_view.setObjectName("detailPane")
        self._summary_view.setReadOnly(True)
        self._summary_view.setPlaceholderText("Click Generate Summary to capture and format a concise Markdown report...")
        sum_lay.addWidget(self._summary_view, 1)
        root.addWidget(sum_card, 1)

    def _discover_upnp(self) -> None:
        self._btn_upnp.setEnabled(False)
        self._upnp_status.setText("Discovering UPnP IGD routers...")
        set_role(self._upnp_status, "statusInfo")

        def work(worker: Worker) -> List[Dict[str, str]]:
            if worker.is_cancelled:
                return []
            return engine.discover_upnp_igd(timeout=2.0)

        def on_done(devices: List[Dict[str, str]]) -> None:
            if not widget_is_valid(self):
                return
            self._btn_upnp.setEnabled(True)
            devices = devices or []
            self._upnp_table.setRowCount(len(devices))
            for row, dev in enumerate(devices):
                self._upnp_table.setItem(row, 0, centered_item(dev.get("ip", "")))
                self._upnp_table.setItem(row, 1, centered_item(dev.get("server", "")))
                self._upnp_table.setItem(row, 2, centered_item(dev.get("location", "")))
                self._upnp_table.setItem(row, 3, centered_item(dev.get("usn", "")))
            if devices:
                self._upnp_status.setText(f"Found {len(devices)} UPnP IGD device(s).")
                set_role(self._upnp_status, "statusSuccess")
            else:
                self._upnp_status.setText("No UPnP IGD routers responded (UPnP may be disabled).")
                set_role(self._upnp_status, "statusWarning")

        def on_error(err: str) -> None:
            if not widget_is_valid(self):
                return
            self._btn_upnp.setEnabled(True)
            self._upnp_status.setText(f"Discovery failed: {err}")
            set_role(self._upnp_status, "statusError")

        self._run_worker(work, on_done, on_error)

    def _check_ntp(self) -> None:
        server = self._ntp_server.text().strip() or "pool.ntp.org"
        self._btn_ntp.setEnabled(False)
        self._ntp_status.setText(f"Querying {server} (UDP:123)...")
        set_role(self._ntp_status, "statusInfo")

        def work(worker: Worker) -> Tuple[bool, Optional[float], str]:
            if worker.is_cancelled:
                return False, None, "Cancelled"
            return engine.check_ntp_offset(server=server, timeout=2.5)

        def on_done(result: Tuple[bool, Optional[float], str]) -> None:
            if not widget_is_valid(self):
                return
            self._btn_ntp.setEnabled(True)
            ok, offset_ms, msg = result
            self._last_ntp_note = msg
            self._ntp_status.setText(msg)
            if not ok or offset_ms is None:
                set_role(self._ntp_status, "statusError")
            elif abs(offset_ms) < 100.0:
                set_role(self._ntp_status, "statusSuccess")
            elif abs(offset_ms) < 1000.0:
                set_role(self._ntp_status, "statusWarning")
            else:
                set_role(self._ntp_status, "statusError")

        def on_error(err: str) -> None:
            if not widget_is_valid(self):
                return
            self._btn_ntp.setEnabled(True)
            self._ntp_status.setText(f"NTP error: {err}")
            set_role(self._ntp_status, "statusError")

        self._run_worker(work, on_done, on_error)

    def _generate_summary(self) -> None:
        self._btn_gen.setEnabled(False)
        self._sum_status.setText("Capturing snapshot & building Markdown summary...")
        set_role(self._sum_status, "statusInfo")
        ntp_note = self._last_ntp_note

        def work(worker: Worker) -> str:
            if worker.is_cancelled:
                return ""
            snap = engine.capture_network_snapshot()
            return engine.build_diagnostic_markdown_summary(snap, ntp_note=ntp_note)

        def on_done(md: str) -> None:
            if not widget_is_valid(self):
                return
            self._btn_gen.setEnabled(True)
            self._summary_view.setPlainText(md)
            self._btn_copy_md.setEnabled(bool(md))
            self._sum_status.setText("Summary ready — click Copy Markdown to paste into chat.")
            set_role(self._sum_status, "statusSuccess")

        def on_error(err: str) -> None:
            if not widget_is_valid(self):
                return
            self._btn_gen.setEnabled(True)
            self._sum_status.setText(f"Failed to build summary: {err}")
            set_role(self._sum_status, "statusError")

        self._run_worker(work, on_done, on_error)

    def _copy_summary(self) -> None:
        text = self._summary_view.toPlainText()
        if text:
            _copy_to_clipboard(text)
            self._sum_status.setText("Copied Markdown summary to clipboard.")
            set_role(self._sum_status, "statusInfo")


# ---------------------------------------------------------------------------
# Main Module Class
# ---------------------------------------------------------------------------

class LanUtilitiesModule(BaseModule):
    name = "LAN Utilities"
    icon = "🧰"
    description = (
        "Temporary LAN HTTP file share, Wi-Fi password & QR generator, "
        "Network Snapshot & Diff, UPnP IGD discovery, NTP clock check, "
        "and Clipboard Diagnostics."
    )
    requires_admin = False
    group = ModuleGroup.SYSTEM

    def __init__(self) -> None:
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._tabs: Optional[QTabWidget] = None
        self._share_tab: Optional[_FileShareTab] = None
        self._wifi_tab: Optional[_WifiQrTab] = None
        self._snap_tab: Optional[_SnapshotDiffTab] = None
        self._upnp_tab: Optional[_UpnpNtpSummaryTab] = None

    def on_start(self, app: Any) -> None:
        self.app = app

    def create_widget(self) -> QWidget:
        root = QWidget()
        lay = QVBoxLayout(root)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        tabs = QTabWidget()
        self._share_tab = _FileShareTab(parent=tabs)
        self._wifi_tab = _WifiQrTab(self._start_worker, parent=tabs)
        self._snap_tab = _SnapshotDiffTab(self._start_worker, parent=tabs)
        self._upnp_tab = _UpnpNtpSummaryTab(self._start_worker, parent=tabs)

        tabs.addTab(self._share_tab, "Quick LAN File Share")
        tabs.addTab(self._wifi_tab, "Wi-Fi Keys & QR")
        tabs.addTab(self._snap_tab, "Snapshot & Diff")
        tabs.addTab(self._upnp_tab, "UPnP, NTP & Summary")

        lay.addWidget(tabs)
        self._tabs = tabs
        from ui.help import pane_help
        pane_help.apply(root, _INTRO, _CONTROLS, _HEADERS, _FIELDS, _TABS)
        self._widget = root
        return root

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

    def refresh_data(self) -> None:
        """Safe even if `create_widget()` was never called."""
        if not widget_is_valid(self._widget):
            return
        # LAN Utilities actions are on-demand; no heavy background work on tick.

    def _stop_share_and_workers(self) -> None:
        if self._share_tab is not None and widget_is_valid(self._share_tab):
            self._share_tab.stop_share()
        elif self._share_tab is not None and getattr(self._share_tab, "_server", None) is not None:
            try:
                self._share_tab._server.stop()
            except Exception:
                logger.warning("_stop_share_and_workers: stop() failed", exc_info=True)
            self._share_tab._server = None
        retire(self._workers)

    def on_deactivate(self) -> None:
        self._stop_share_and_workers()

    def on_stop(self) -> None:
        self._stop_share_and_workers()
