"""Gaming & Latency Lab UI module for WinClientTool.

Thin PyQt6 wrapper around `modules.network_diagnostics.gaming_latency`.
Relies strictly on shared QSS object names and `core.table_ui.set_role()`.
"""
from __future__ import annotations

import logging
from typing import Callable, List, Optional, Tuple

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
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
from core.table_ui import NumericSortItem, centered_item, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.network_diagnostics import gaming_latency as gl
from ui.table_style import apply_table_style

logger = logging.getLogger(__name__)


_INTRO = ("Measure what matters for online games: latency and jitter to game regions, a pre-flight check "
          "of this PC's connection, latency under load (bufferbloat), the largest packet the path carries "
          "(MTU), per-hop loss (MTR) and the NAT type. Every test only measures; nothing is changed.")
_TABS = {
    "Ping Matrix & Pre-Flight": "Ping game regions at once and grade them, and check this PC's adapter, gateway and services.",
    "Bufferbloat & MTU": "Measure how much latency rises while the line is busy, and find the path MTU.",
    "Live MTR": "Trace the route and measure loss and latency at every hop.",
    "NAT & Public IP": "Find the public IP and whether this PC sits behind NAT, double NAT or carrier-grade NAT.",
}
_CONTROLS = {
    "Run Ping Matrix": "Ping every listed game region at once and grade latency, jitter and loss.",
    "Run Pre-Flight": "Check the active adapter (wired or Wi-Fi), link speed, gateway, Delivery Optimization and related services. Reads only.",
    "Stop": "Stop the running test. A ping already sent still completes.",
    "Run Bufferbloat Test": "Ping the host while idle, then while downloading about 25 MB from a speed-test server, and grade the rise in latency. Uses that much data.",
    "Discover Path MTU": "Send ping packets with Don't Fragment set, between 1200 and 1472 bytes, to find the largest that gets through.",
    "Run MTR Snapshot": "Trace the route to the target (tracert -d), then ping every hop for the chosen number of rounds.",
    "Detect NAT & Public IP": "Ask a STUN server and public IP services for this PC's public address, and look at the first hops for CGNAT or double NAT.",
}
_FIELDS = {
    "_bb_host": "Host to ping while measuring. 1.1.1.1 is Cloudflare DNS.",
    "_mtu_host": "Host to send the MTU probes to.",
    "_host_combo": "Route target: pick a game region or type a host name or IP.",
    "_rounds": "How many pings to send to every hop.",
}
_HEADERS = {
    "Target": "Game service or region being pinged.",
    "Region": "Where that server is.",
    "Host": "Host name or IP pinged.",
    "Min (ms)": "Fastest reply.",
    "Avg (ms)": "Average reply time.",
    "Max (ms)": "Slowest reply.",
    "Jitter (ms)": "How much reply times vary; high jitter feels like stutter.",
    "Loss %": "Share of pings that got no reply.",
    "Grade": "A+ to F from average latency, jitter and loss.",
    "Check": "What the pre-flight looked at.",
    "Status": "Result of the check; unknown means it could not be read.",
    "Detail": "What was read, and why it matters.",
    "Hop": "Position on the route, 1 being the first router.",
    "IP Address": "Router at that hop; * means it did not answer.",
    "Sent": "Pings sent to this hop.",
    "Last (ms)": "Most recent reply time.",
    "Best (ms)": "Fastest reply time.",
    "Worst (ms)": "Slowest reply time.",
}


# ---------------------------------------------------------------------------
# Reusable QSS-styled helpers (zero inline setStyleSheet)
# ---------------------------------------------------------------------------

def _make_kpi_tile(label_text: str, initial_value: str = "—") -> Tuple[QFrame, QLabel]:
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


def _make_table(columns: List[str], numeric_cols: Optional[List[int]] = None) -> QTableWidget:
    table = QTableWidget(0, len(columns))
    table.setHorizontalHeaderLabels(columns)
    apply_table_style(table, numeric_columns=numeric_cols or [])
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.verticalHeader().setVisible(False)
    table.setSortingEnabled(True)
    hdr = table.horizontalHeader()
    hdr.setStretchLastSection(True)
    for idx in range(len(columns) - 1):
        hdr.setSectionResizeMode(idx, QHeaderView.ResizeMode.ResizeToContents)
    return table


def _fmt_ms(value: Optional[float]) -> str:
    return "—" if value is None else f"{value:.1f}"


def _grade_role(grade: str) -> str:
    if grade in ("A+", "A"):
        return "statusSuccess"
    if grade in ("B", "C"):
        return "statusWarning"
    if grade in ("D", "F"):
        return "statusError"
    return "muted"


# ---------------------------------------------------------------------------
# Tab 1: Ping Matrix & Pre-Flight
# ---------------------------------------------------------------------------

class _PingMatrixTab(QWidget):
    def __init__(self, start_worker: Callable[[Worker], None], cancel_workers: Callable[[], None]) -> None:
        super().__init__()
        self._start_worker = start_worker
        self._cancel_workers = cancel_workers
        self._matrix_running = False
        self._preflight_running = False
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(10)

        # KPI bar
        kpi_bar = QFrame()
        kpi_bar.setObjectName("secCategoryBar")
        kpi_lay = QHBoxLayout(kpi_bar)
        kpi_lay.setContentsMargins(8, 6, 8, 6)
        kpi_lay.setSpacing(8)
        t_best, self._kpi_best = _make_kpi_tile("Best Ping")
        t_jit, self._kpi_jitter = _make_kpi_tile("Avg Jitter")
        t_loss, self._kpi_loss = _make_kpi_tile("Avg Loss")
        t_pre, self._kpi_preflight = _make_kpi_tile("Pre-Flight")
        for tile in (t_best, t_jit, t_loss, t_pre):
            kpi_lay.addWidget(tile, 1)
        root.addWidget(kpi_bar)

        # Action bar
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self._btn_matrix = QPushButton("Run Ping Matrix")
        self._btn_matrix.setObjectName("secPrimaryBtn")
        self._btn_matrix.clicked.connect(self.run_matrix)

        self._btn_preflight = QPushButton("Run Pre-Flight")
        self._btn_preflight.setObjectName("compactBtn")
        self._btn_preflight.clicked.connect(self.run_preflight)

        self._btn_stop = QPushButton("Stop")
        self._btn_stop.setObjectName("compactBtn")
        self._btn_stop.setEnabled(False)
        self._btn_stop.clicked.connect(self._on_stop_clicked)

        self._status = QLabel("Ready — click Run Ping Matrix or Run Pre-Flight.")
        set_role(self._status, "muted")

        bar.addWidget(self._btn_matrix)
        bar.addWidget(self._btn_preflight)
        bar.addWidget(self._btn_stop)
        bar.addWidget(self._status, 1)
        root.addLayout(bar)

        # Splitter: Ping Matrix (top) + Pre-Flight (bottom)
        splitter = QSplitter(Qt.Orientation.Vertical)

        m_card, m_lay = _make_panel_card("Gaming & DNS Ping Matrix")
        self._matrix_table = _make_table(
            ["Target", "Region", "Host", "Min (ms)", "Avg (ms)", "Max (ms)", "Jitter (ms)", "Loss %", "Grade"],
            numeric_cols=[3, 4, 5, 6, 7],
        )
        m_lay.addWidget(self._matrix_table)
        splitter.addWidget(m_card)

        p_card, p_lay = _make_panel_card("Gaming Pre-Flight Checks")
        self._preflight_table = _make_table(["Check", "Status", "Detail"])
        p_lay.addWidget(self._preflight_table)
        splitter.addWidget(p_card)

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter, 1)

    def _update_buttons(self) -> None:
        if not widget_is_valid(self):
            return
        busy = self._matrix_running or self._preflight_running
        self._btn_matrix.setEnabled(not self._matrix_running)
        self._btn_preflight.setEnabled(not self._preflight_running)
        self._btn_stop.setEnabled(busy)

    def _on_stop_clicked(self) -> None:
        self._cancel_workers()
        self._matrix_running = False
        self._preflight_running = False
        self._update_buttons()
        if widget_is_valid(self):
            self._status.setText("Cancelled.")
            set_role(self._status, "muted")

    def run_matrix(self) -> None:
        if self._matrix_running or not widget_is_valid(self):
            return
        self._matrix_running = True
        self._update_buttons()
        self._status.setText("Probing gaming & DNS targets…")
        set_role(self._status, "statusInfo")

        def work(worker: Worker):
            return gl.run_ping_matrix(
                targets=gl.GAMING_TARGETS,
                count=4,
                is_cancelled=lambda: worker.is_cancelled,
            )

        w = Worker(work)
        w.signals.result.connect(lambda res: self._on_matrix_done(res) if widget_is_valid(self) else None)
        w.signals.error.connect(lambda err: self._on_matrix_error(err) if widget_is_valid(self) else None)
        w.signals.cancelled.connect(lambda: self._on_matrix_cancelled() if widget_is_valid(self) else None)
        self._start_worker(w)

    def _on_matrix_done(self, rows: List[gl.PingMatrixRow]) -> None:
        self._matrix_running = False
        self._update_buttons()
        self._matrix_table.setSortingEnabled(False)
        self._matrix_table.setRowCount(len(rows))

        valid_avgs: List[float] = []
        valid_jits: List[float] = []
        losses: List[float] = []

        for r_idx, row in enumerate(rows):
            if row.avg_ms is not None:
                valid_avgs.append(row.avg_ms)
            if row.jitter_ms is not None:
                valid_jits.append(row.jitter_ms)
            losses.append(row.loss_pct)

            self._matrix_table.setItem(r_idx, 0, centered_item(row.name, sortable=True))
            self._matrix_table.setItem(r_idx, 1, centered_item(row.region, sortable=True))
            self._matrix_table.setItem(r_idx, 2, centered_item(row.host, sortable=True))
            self._matrix_table.setItem(r_idx, 3, NumericSortItem(_fmt_ms(row.min_ms), row.min_ms if row.min_ms is not None else 1e9))
            self._matrix_table.setItem(r_idx, 4, NumericSortItem(_fmt_ms(row.avg_ms), row.avg_ms if row.avg_ms is not None else 1e9))
            self._matrix_table.setItem(r_idx, 5, NumericSortItem(_fmt_ms(row.max_ms), row.max_ms if row.max_ms is not None else 1e9))
            self._matrix_table.setItem(r_idx, 6, NumericSortItem(_fmt_ms(row.jitter_ms), row.jitter_ms if row.jitter_ms is not None else 1e9))
            self._matrix_table.setItem(r_idx, 7, NumericSortItem(f"{row.loss_pct:.1f}%", row.loss_pct))
            self._matrix_table.setItem(r_idx, 8, centered_item(row.grade, sortable=True))

        self._matrix_table.setSortingEnabled(True)

        self._kpi_best.setText(f"{min(valid_avgs):.1f} ms" if valid_avgs else "—")
        self._kpi_jitter.setText(f"{sum(valid_jits) / len(valid_jits):.1f} ms" if valid_jits else "—")
        self._kpi_loss.setText(f"{sum(losses) / len(losses):.1f}%" if losses else "—")

        self._status.setText(f"Ping matrix complete ({len(rows)} targets).")
        set_role(self._status, "statusSuccess" if valid_avgs else "statusWarning")

    def _on_matrix_error(self, err: str) -> None:
        self._matrix_running = False
        self._update_buttons()
        self._status.setText(f"Ping matrix failed: {err}")
        set_role(self._status, "statusError")

    def _on_matrix_cancelled(self) -> None:
        self._matrix_running = False
        self._update_buttons()

    def run_preflight(self) -> None:
        if self._preflight_running or not widget_is_valid(self):
            return
        self._preflight_running = True
        self._update_buttons()
        self._status.setText("Running gaming pre-flight checks…")
        set_role(self._status, "statusInfo")

        def work(worker: Worker):
            return gl.run_gaming_preflight(is_cancelled=lambda: worker.is_cancelled)

        w = Worker(work)
        w.signals.result.connect(lambda res: self._on_preflight_done(res) if widget_is_valid(self) else None)
        w.signals.error.connect(lambda err: self._on_preflight_error(err) if widget_is_valid(self) else None)
        w.signals.cancelled.connect(lambda: self._on_preflight_cancelled() if widget_is_valid(self) else None)
        self._start_worker(w)

    def _on_preflight_done(self, items: List[gl.PreflightItem]) -> None:
        self._preflight_running = False
        self._update_buttons()
        self._preflight_table.setSortingEnabled(False)
        self._preflight_table.setRowCount(len(items))

        issues = 0
        warnings = 0
        for r_idx, item in enumerate(items):
            if item.status == "Issue":
                issues += 1
            elif item.status == "Warning":
                warnings += 1
            self._preflight_table.setItem(r_idx, 0, centered_item(item.check, sortable=True))
            self._preflight_table.setItem(r_idx, 1, centered_item(item.status, sortable=True))
            detail_item = centered_item(item.detail, sortable=False)
            detail_item.setTextAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
            self._preflight_table.setItem(r_idx, 2, detail_item)

        self._preflight_table.setSortingEnabled(True)

        if issues:
            self._kpi_preflight.setText(f"{issues} Issue(s)")
            set_role(self._status, "statusError")
        elif warnings:
            self._kpi_preflight.setText(f"{warnings} Warning(s)")
            set_role(self._status, "statusWarning")
        else:
            self._kpi_preflight.setText("All OK")
            set_role(self._status, "statusSuccess")
        self._status.setText(f"Pre-flight complete: {len(items)} checks ({issues} issues, {warnings} warnings).")

    def _on_preflight_error(self, err: str) -> None:
        self._preflight_running = False
        self._update_buttons()
        self._status.setText(f"Pre-flight failed: {err}")
        set_role(self._status, "statusError")

    def _on_preflight_cancelled(self) -> None:
        self._preflight_running = False
        self._update_buttons()


# ---------------------------------------------------------------------------
# Tab 2: Bufferbloat & Path MTU
# ---------------------------------------------------------------------------

class _BufferbloatMtuTab(QWidget):
    def __init__(self, start_worker: Callable[[Worker], None], cancel_workers: Callable[[], None]) -> None:
        super().__init__()
        self._start_worker = start_worker
        self._cancel_workers = cancel_workers
        self._bb_running = False
        self._mtu_running = False
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(12)

        # --- Bufferbloat card ---
        bb_card, bb_lay = _make_panel_card("Bufferbloat Test (Idle vs Loaded Latency)")
        bb_bar = QHBoxLayout()
        bb_bar.setSpacing(8)
        bb_bar.addWidget(QLabel("Ping Host:"))
        self._bb_host = QLineEdit("1.1.1.1")
        self._bb_host.setObjectName("mono")
        self._bb_host.setPlaceholderText("e.g. 1.1.1.1")
        self._btn_bb = QPushButton("Run Bufferbloat Test")
        self._btn_bb.setObjectName("secPrimaryBtn")
        self._btn_bb.clicked.connect(self.run_bufferbloat)
        self._btn_bb_stop = QPushButton("Stop")
        self._btn_bb_stop.setObjectName("compactBtn")
        self._btn_bb_stop.setEnabled(False)
        self._btn_bb_stop.clicked.connect(self._on_stop)
        bb_bar.addWidget(self._bb_host, 1)
        bb_bar.addWidget(self._btn_bb)
        bb_bar.addWidget(self._btn_bb_stop)
        bb_lay.addLayout(bb_bar)

        bb_kpi_row = QHBoxLayout()
        bb_kpi_row.setSpacing(8)
        t_g, self._bb_grade = _make_kpi_tile("Grade")
        t_i, self._bb_idle = _make_kpi_tile("Idle Ping")
        t_l, self._bb_loaded = _make_kpi_tile("Loaded Ping")
        t_d, self._bb_delta = _make_kpi_tile("Latency Delta")
        t_s, self._bb_speed = _make_kpi_tile("Download")
        for tile in (t_g, t_i, t_l, t_d, t_s):
            bb_kpi_row.addWidget(tile, 1)
        bb_lay.addLayout(bb_kpi_row)

        self._bb_summary = QLabel("Measures latency spike while downloading a test stream.")
        self._bb_summary.setObjectName("secInfoStrip")
        self._bb_summary.setWordWrap(True)
        bb_lay.addWidget(self._bb_summary)
        root.addWidget(bb_card)

        # --- Path MTU card ---
        mtu_card, mtu_lay = _make_panel_card("Path MTU Discovery (DF-Bit Binary Search)")
        mtu_bar = QHBoxLayout()
        mtu_bar.setSpacing(8)
        mtu_bar.addWidget(QLabel("Target Host:"))
        self._mtu_host = QLineEdit("1.1.1.1")
        self._mtu_host.setObjectName("mono")
        self._mtu_host.setPlaceholderText("e.g. 1.1.1.1")
        self._btn_mtu = QPushButton("Discover Path MTU")
        self._btn_mtu.setObjectName("secPrimaryBtn")
        self._btn_mtu.clicked.connect(self.run_mtu)
        self._btn_mtu_stop = QPushButton("Stop")
        self._btn_mtu_stop.setObjectName("compactBtn")
        self._btn_mtu_stop.setEnabled(False)
        self._btn_mtu_stop.clicked.connect(self._on_stop)
        mtu_bar.addWidget(self._mtu_host, 1)
        mtu_bar.addWidget(self._btn_mtu)
        mtu_bar.addWidget(self._btn_mtu_stop)
        mtu_lay.addLayout(mtu_bar)

        mtu_kpi_row = QHBoxLayout()
        mtu_kpi_row.setSpacing(8)
        t_opt, self._mtu_optimal = _make_kpi_tile("Optimal MTU")
        t_pay, self._mtu_payload = _make_kpi_tile("Max Payload")
        t_tgt, self._mtu_target = _make_kpi_tile("Target Host")
        for tile in (t_opt, t_pay, t_tgt):
            mtu_kpi_row.addWidget(tile, 1)
        mtu_lay.addLayout(mtu_kpi_row)

        self._mtu_note = QLabel("Finds largest unfragmented packet between 1200 and 1472 bytes (+28 IP/ICMP header).")
        self._mtu_note.setObjectName("secInfoStrip")
        self._mtu_note.setWordWrap(True)
        mtu_lay.addWidget(self._mtu_note)
        root.addWidget(mtu_card)

        root.addStretch(1)

    def _on_stop(self) -> None:
        self._cancel_workers()
        self._bb_running = False
        self._mtu_running = False
        if widget_is_valid(self):
            self._btn_bb.setEnabled(True)
            self._btn_bb_stop.setEnabled(False)
            self._btn_mtu.setEnabled(True)
            self._btn_mtu_stop.setEnabled(False)

    def run_bufferbloat(self) -> None:
        if self._bb_running or not widget_is_valid(self):
            return
        host = self._bb_host.text().strip() or "1.1.1.1"
        self._bb_running = True
        self._btn_bb.setEnabled(False)
        self._btn_bb_stop.setEnabled(True)
        self._bb_summary.setText(f"Running bufferbloat test against {host} (idle + loaded)…")

        def work(worker: Worker):
            return gl.run_bufferbloat_test(ping_host=host, is_cancelled=lambda: worker.is_cancelled)

        w = Worker(work)
        w.signals.result.connect(lambda res: self._on_bb_done(res) if widget_is_valid(self) else None)
        w.signals.error.connect(lambda err: self._on_bb_err(err) if widget_is_valid(self) else None)
        w.signals.cancelled.connect(lambda: self._on_bb_cancelled() if widget_is_valid(self) else None)
        self._start_worker(w)

    def _on_bb_done(self, res: gl.BufferbloatResult) -> None:
        self._bb_running = False
        self._btn_bb.setEnabled(True)
        self._btn_bb_stop.setEnabled(False)
        self._bb_grade.setText(res.grade)
        set_role(self._bb_grade, _grade_role(res.grade))
        self._bb_idle.setText(f"{res.idle_ms:.1f} ms" if res.idle_ms is not None else "—")
        self._bb_loaded.setText(f"{res.loaded_ms:.1f} ms" if res.loaded_ms is not None else "—")
        self._bb_delta.setText(f"+{res.delta_ms:.1f} ms" if res.delta_ms is not None else "—")
        self._bb_speed.setText(f"{res.download_mbps:.1f} Mbps" if res.download_mbps is not None else "—")
        self._bb_summary.setText(res.summary)

    def _on_bb_err(self, err: str) -> None:
        self._bb_running = False
        self._btn_bb.setEnabled(True)
        self._btn_bb_stop.setEnabled(False)
        self._bb_summary.setText(f"Bufferbloat test error: {err}")

    def _on_bb_cancelled(self) -> None:
        self._bb_running = False
        self._btn_bb.setEnabled(True)
        self._btn_bb_stop.setEnabled(False)

    def run_mtu(self) -> None:
        if self._mtu_running or not widget_is_valid(self):
            return
        host = self._mtu_host.text().strip() or "1.1.1.1"
        self._mtu_running = True
        self._btn_mtu.setEnabled(False)
        self._btn_mtu_stop.setEnabled(True)
        self._mtu_note.setText(f"Discovering Path MTU to {host}…")

        def work(worker: Worker):
            return gl.discover_path_mtu(host=host, is_cancelled=lambda: worker.is_cancelled)

        w = Worker(work)
        w.signals.result.connect(lambda res: self._on_mtu_done(res) if widget_is_valid(self) else None)
        w.signals.error.connect(lambda err: self._on_mtu_err(err) if widget_is_valid(self) else None)
        w.signals.cancelled.connect(lambda: self._on_mtu_cancelled() if widget_is_valid(self) else None)
        self._start_worker(w)

    def _on_mtu_done(self, res: gl.MtuResult) -> None:
        self._mtu_running = False
        self._btn_mtu.setEnabled(True)
        self._btn_mtu_stop.setEnabled(False)
        self._mtu_optimal.setText(f"{res.optimal_mtu} B" if res.optimal_mtu else "—")
        self._mtu_payload.setText(f"{res.max_payload} B" if res.max_payload else "—")
        self._mtu_target.setText(res.host)
        self._mtu_note.setText(res.note)

    def _on_mtu_err(self, err: str) -> None:
        self._mtu_running = False
        self._btn_mtu.setEnabled(True)
        self._btn_mtu_stop.setEnabled(False)
        self._mtu_note.setText(f"MTU discovery error: {err}")

    def _on_mtu_cancelled(self) -> None:
        self._mtu_running = False
        self._btn_mtu.setEnabled(True)
        self._btn_mtu_stop.setEnabled(False)


# ---------------------------------------------------------------------------
# Tab 3: Live MTR
# ---------------------------------------------------------------------------

class _LiveMtrTab(QWidget):
    def __init__(self, start_worker: Callable[[Worker], None], cancel_workers: Callable[[], None]) -> None:
        super().__init__()
        self._start_worker = start_worker
        self._cancel_workers = cancel_workers
        self._running = False
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        bar.addWidget(QLabel("Target:"))
        self._host_combo = QComboBox()
        self._host_combo.setEditable(True)
        for name, _region, host in gl.GAMING_TARGETS:
            self._host_combo.addItem(f"{host} ({name})", host)
        self._host_combo.setCurrentText("1.1.1.1")

        bar.addWidget(QLabel("Rounds:"))
        self._rounds = QSpinBox()
        self._rounds.setRange(1, 10)
        self._rounds.setValue(3)

        self._btn_run = QPushButton("Run MTR Snapshot")
        self._btn_run.setObjectName("secPrimaryBtn")
        self._btn_run.clicked.connect(self.run_mtr)

        self._btn_stop = QPushButton("Stop")
        self._btn_stop.setObjectName("compactBtn")
        self._btn_stop.setEnabled(False)
        self._btn_stop.clicked.connect(self._on_stop)

        self._status = QLabel("Ready — enter a host or pick a gaming target.")
        set_role(self._status, "muted")

        bar.addWidget(self._host_combo, 2)
        bar.addWidget(self._rounds)
        bar.addWidget(self._btn_run)
        bar.addWidget(self._btn_stop)
        bar.addWidget(self._status, 2)
        root.addLayout(bar)

        kpi_bar = QFrame()
        kpi_bar.setObjectName("secCategoryBar")
        kpi_lay = QHBoxLayout(kpi_bar)
        kpi_lay.setContentsMargins(8, 6, 8, 6)
        kpi_lay.setSpacing(8)
        t_hops, self._kpi_hops = _make_kpi_tile("Hops")
        t_end, self._kpi_end = _make_kpi_tile("Final Hop Avg")
        t_worst, self._kpi_worst = _make_kpi_tile("Worst Hop Avg")
        for tile in (t_hops, t_end, t_worst):
            kpi_lay.addWidget(tile, 1)
        root.addWidget(kpi_bar)

        card, card_lay = _make_panel_card("Route Hop Latency Breakdown")
        self._table = _make_table(
            ["Hop", "IP Address", "Sent", "Loss %", "Last (ms)", "Avg (ms)", "Best (ms)", "Worst (ms)"],
            numeric_cols=[0, 2, 3, 4, 5, 6, 7],
        )
        card_lay.addWidget(self._table)
        root.addWidget(card, 1)

    def _selected_host(self) -> str:
        text = self._host_combo.currentText().strip()
        if " (" in text:
            return text.split(" (", 1)[0].strip()
        return text or "1.1.1.1"

    def _on_stop(self) -> None:
        self._cancel_workers()
        self._running = False
        if widget_is_valid(self):
            self._btn_run.setEnabled(True)
            self._btn_stop.setEnabled(False)
            self._status.setText("Cancelled.")
            set_role(self._status, "muted")

    def run_mtr(self) -> None:
        if self._running or not widget_is_valid(self):
            return
        host = self._selected_host()
        rounds = self._rounds.value()
        self._running = True
        self._btn_run.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self._status.setText(f"Tracing route & probing {host} ({rounds} rounds/hop)…")
        set_role(self._status, "statusInfo")

        def work(worker: Worker):
            return gl.run_mtr_snapshot(host=host, rounds=rounds, is_cancelled=lambda: worker.is_cancelled)

        w = Worker(work)
        w.signals.result.connect(lambda res: self._on_done(res) if widget_is_valid(self) else None)
        w.signals.error.connect(lambda err: self._on_err(err) if widget_is_valid(self) else None)
        w.signals.cancelled.connect(lambda: self._on_cancelled() if widget_is_valid(self) else None)
        self._start_worker(w)

    def _on_done(self, hops: List[gl.MtrHop]) -> None:
        self._running = False
        self._btn_run.setEnabled(True)
        self._btn_stop.setEnabled(False)

        self._table.setSortingEnabled(False)
        self._table.setRowCount(len(hops))

        avgs: List[float] = []
        for idx, h in enumerate(hops):
            if h.avg_ms is not None:
                avgs.append(h.avg_ms)
            self._table.setItem(idx, 0, NumericSortItem(str(h.hop), h.hop))
            self._table.setItem(idx, 1, centered_item(h.ip, sortable=True))
            self._table.setItem(idx, 2, NumericSortItem(str(h.sent), h.sent))
            self._table.setItem(idx, 3, NumericSortItem(f"{h.loss_pct:.1f}%", h.loss_pct))
            self._table.setItem(idx, 4, NumericSortItem(_fmt_ms(h.last_ms), h.last_ms if h.last_ms is not None else 1e9))
            self._table.setItem(idx, 5, NumericSortItem(_fmt_ms(h.avg_ms), h.avg_ms if h.avg_ms is not None else 1e9))
            self._table.setItem(idx, 6, NumericSortItem(_fmt_ms(h.best_ms), h.best_ms if h.best_ms is not None else 1e9))
            self._table.setItem(idx, 7, NumericSortItem(_fmt_ms(h.worst_ms), h.worst_ms if h.worst_ms is not None else 1e9))

        self._table.setSortingEnabled(True)

        self._kpi_hops.setText(str(len(hops)))
        self._kpi_end.setText(f"{avgs[-1]:.1f} ms" if avgs else "—")
        self._kpi_worst.setText(f"{max(avgs):.1f} ms" if avgs else "—")
        self._status.setText(f"MTR complete: {len(hops)} hops discovered.")
        set_role(self._status, "statusSuccess" if hops else "statusWarning")

    def _on_err(self, err: str) -> None:
        self._running = False
        self._btn_run.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self._status.setText(f"MTR failed: {err}")
        set_role(self._status, "statusError")

    def _on_cancelled(self) -> None:
        self._running = False
        self._btn_run.setEnabled(True)
        self._btn_stop.setEnabled(False)


# ---------------------------------------------------------------------------
# Tab 4: NAT & Public IP
# ---------------------------------------------------------------------------

class _NatPublicIpTab(QWidget):
    def __init__(self, start_worker: Callable[[Worker], None], cancel_workers: Callable[[], None]) -> None:
        super().__init__()
        self._start_worker = start_worker
        self._cancel_workers = cancel_workers
        self._running = False
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self._btn_detect = QPushButton("Detect NAT & Public IP")
        self._btn_detect.setObjectName("secPrimaryBtn")
        self._btn_detect.clicked.connect(self.run_detect)

        self._btn_stop = QPushButton("Stop")
        self._btn_stop.setObjectName("compactBtn")
        self._btn_stop.setEnabled(False)
        self._btn_stop.clicked.connect(self._on_stop)

        self._status = QLabel("Uses RFC 5389 STUN (UDP) and public IP lookup to detect NAT / CGNAT.")
        set_role(self._status, "muted")

        bar.addWidget(self._btn_detect)
        bar.addWidget(self._btn_stop)
        bar.addWidget(self._status, 1)
        root.addLayout(bar)

        kpi_bar1 = QFrame()
        kpi_bar1.setObjectName("secCategoryBar")
        row1 = QHBoxLayout(kpi_bar1)
        row1.setContentsMargins(8, 6, 8, 6)
        row1.setSpacing(8)
        t_loc, self._kpi_local = _make_kpi_tile("Local IP")
        t_v4, self._kpi_v4 = _make_kpi_tile("Public IPv4")
        t_v6, self._kpi_v6 = _make_kpi_tile("Public IPv6")
        for tile in (t_loc, t_v4, t_v6):
            row1.addWidget(tile, 1)
        root.addWidget(kpi_bar1)

        kpi_bar2 = QFrame()
        kpi_bar2.setObjectName("secCategoryBar")
        row2 = QHBoxLayout(kpi_bar2)
        row2.setContentsMargins(8, 6, 8, 6)
        row2.setSpacing(8)
        t_stun, self._kpi_stun = _make_kpi_tile("STUN Mapped Endpoint")
        t_cg, self._kpi_cgnat = _make_kpi_tile("CGNAT")
        t_dn, self._kpi_double = _make_kpi_tile("Double NAT")
        for tile in (t_stun, t_cg, t_dn):
            row2.addWidget(tile, 1)
        root.addWidget(kpi_bar2)

        card, card_lay = _make_panel_card("NAT Topology & Gaming Diagnostics")
        self._detail = QPlainTextEdit()
        self._detail.setObjectName("detailPane")
        self._detail.setReadOnly(True)
        self._detail.setPlainText("Click 'Detect NAT & Public IP' to run STUN and NAT topology checks.")
        card_lay.addWidget(self._detail)
        root.addWidget(card, 1)

    def _on_stop(self) -> None:
        self._cancel_workers()
        self._running = False
        if widget_is_valid(self):
            self._btn_detect.setEnabled(True)
            self._btn_stop.setEnabled(False)
            self._status.setText("Cancelled.")
            set_role(self._status, "muted")

    def run_detect(self) -> None:
        if self._running or not widget_is_valid(self):
            return
        self._running = True
        self._btn_detect.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self._status.setText("Probing STUN server & public endpoints…")
        set_role(self._status, "statusInfo")

        def work(_worker: Worker):
            return gl.detect_nat_and_public_ip()

        w = Worker(work)
        w.signals.result.connect(lambda res: self._on_done(res) if widget_is_valid(self) else None)
        w.signals.error.connect(lambda err: self._on_err(err) if widget_is_valid(self) else None)
        w.signals.cancelled.connect(lambda: self._on_cancelled() if widget_is_valid(self) else None)
        self._start_worker(w)

    def _on_done(self, report: gl.NatReport) -> None:
        self._running = False
        self._btn_detect.setEnabled(True)
        self._btn_stop.setEnabled(False)

        self._kpi_local.setText(report.local_ip or "—")
        self._kpi_v4.setText(report.public_ipv4 or "—")
        self._kpi_v6.setText(report.public_ipv6 or "None")
        if report.stun_mapped_ip:
            port_part = f":{report.stun_mapped_port}" if report.stun_mapped_port is not None else ""
            self._kpi_stun.setText(f"{report.stun_mapped_ip}{port_part}")
        else:
            self._kpi_stun.setText("Blocked / Timeout")

        self._kpi_cgnat.setText("Suspected" if report.cgnat_suspected else "Not Detected")
        set_role(self._kpi_cgnat, "statusWarning" if report.cgnat_suspected else "statusSuccess")

        self._kpi_double.setText("Suspected" if report.double_nat_suspected else "Not Detected")
        set_role(self._kpi_double, "statusWarning" if report.double_nat_suspected else "statusSuccess")

        lines = [
            f"Summary:         {report.nat_summary}",
            "",
            f"Local IPv4:      {report.local_ip or 'Unavailable'}",
            f"Public IPv4:     {report.public_ipv4 or 'Unavailable'}",
            f"Public IPv6:     {report.public_ipv6 or 'Not detected'}",
            f"STUN Mapped IP:  {report.stun_mapped_ip or 'Unavailable'}",
            f"STUN Port:       {report.stun_mapped_port if report.stun_mapped_port is not None else 'Unavailable'}",
            f"CGNAT Suspected: {'Yes' if report.cgnat_suspected else 'No'}",
            f"Double NAT:      {'Yes' if report.double_nat_suspected else 'No'}",
        ]
        self._detail.setPlainText("\n".join(lines))
        self._status.setText("NAT & Public IP detection complete.")
        set_role(
            self._status,
            "statusWarning" if (report.cgnat_suspected or report.double_nat_suspected) else "statusSuccess",
        )

    def _on_err(self, err: str) -> None:
        self._running = False
        self._btn_detect.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self._status.setText(f"NAT detection failed: {err}")
        set_role(self._status, "statusError")

    def _on_cancelled(self) -> None:
        self._running = False
        self._btn_detect.setEnabled(True)
        self._btn_stop.setEnabled(False)


# ---------------------------------------------------------------------------
# Main BaseModule
# ---------------------------------------------------------------------------

class GamingNetworkModule(BaseModule):
    name = "Gaming & Latency"
    icon = "🎮"
    description = "Gaming server ping matrix, MTR, Bufferbloat, Path MTU, NAT/CGNAT, and Pre-Flight checks."
    requires_admin = False
    group = ModuleGroup.SYSTEM

    def __init__(self) -> None:
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._tabs: Optional[QTabWidget] = None
        self._matrix_tab: Optional[_PingMatrixTab] = None
        self._bb_mtu_tab: Optional[_BufferbloatMtuTab] = None
        self._mtr_tab: Optional[_LiveMtrTab] = None
        self._nat_tab: Optional[_NatPublicIpTab] = None

    def on_start(self, app) -> None:
        self.app = app

    def get_refresh_interval(self) -> Optional[int]:
        return None

    def _start_worker(self, worker: Worker) -> None:
        self._workers.append(worker)
        QThreadPool.globalInstance().start(worker)

    def _cancel_all(self) -> None:
        for w in list(self._workers):
            if hasattr(w, "cancel"):
                w.cancel()
        retire(self._workers)

    def create_widget(self) -> QWidget:
        if self._widget is not None and widget_is_valid(self._widget):
            return self._widget

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        tabs = QTabWidget()
        self._matrix_tab = _PingMatrixTab(self._start_worker, self._cancel_all)
        self._bb_mtu_tab = _BufferbloatMtuTab(self._start_worker, self._cancel_all)
        self._mtr_tab = _LiveMtrTab(self._start_worker, self._cancel_all)
        self._nat_tab = _NatPublicIpTab(self._start_worker, self._cancel_all)

        tabs.addTab(self._matrix_tab, "Ping Matrix & Pre-Flight")
        tabs.addTab(self._bb_mtu_tab, "Bufferbloat & MTU")
        tabs.addTab(self._mtr_tab, "Live MTR")
        tabs.addTab(self._nat_tab, "NAT & Public IP")

        layout.addWidget(tabs)
        self._tabs = tabs
        from ui.help import pane_help
        pane_help.apply(container, _INTRO, _CONTROLS, _HEADERS, _FIELDS, _TABS)
        self._widget = container
        return container

    def on_activate(self) -> None:
        pass

    def refresh_data(self) -> None:
        """Safe even if create_widget() was never called."""
        if not widget_is_valid(self._widget) or not widget_is_valid(self._tabs):
            return
        idx = self._tabs.currentIndex()
        if idx == 0 and widget_is_valid(self._matrix_tab):
            self._matrix_tab.run_matrix()
        elif idx == 3 and widget_is_valid(self._nat_tab):
            self._nat_tab.run_detect()

    def on_deactivate(self) -> None:
        self._cancel_all()

    def on_stop(self) -> None:
        self._cancel_all()
