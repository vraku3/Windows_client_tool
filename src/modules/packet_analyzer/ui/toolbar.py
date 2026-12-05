"""Capture, File I/O, Time Format, Color Legend, and Examples Toolbar."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from modules.packet_analyzer.capture.base import BackendInfo, CaptureInterface
from modules.packet_analyzer.examples.generator import SAMPLE_TRACES
from modules.packet_analyzer.export.exporters import LLM_PROMPT_PRESETS
from modules.packet_analyzer.store.color_rules import DEFAULT_COLOR_RULES
from modules.packet_analyzer.ui.packet_model import (
    TIME_MODE_DELTA_CAPTURED,
    TIME_MODE_DELTA_DISPLAYED,
    TIME_MODE_EPOCH,
    TIME_MODE_RELATIVE,
    TIME_MODE_TIME_OF_DAY,
)
from modules.packet_analyzer.ui.palette import PacketPalette
import logging

logger = logging.getLogger(__name__)


class ColorLegendDialog(QDialog):
    """Interactive Coloring Rules Manager & Legend for all 14 priority color rules."""

    def __init__(self, palette: PacketPalette, disabled_rules: set[int] | None = None, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Packet Coloring Rules & Legend")
        self.resize(760, 460)
        self._disabled: set[int] = set(disabled_rules or ())
        layout = QVBoxLayout(self)

        intro = QLabel(
            "Packets are colored top-to-bottom (first enabled matching rule wins). "
            "Uncheck any rule below to disable its row tinting immediately."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        self._table = QTableWidget(len(DEFAULT_COLOR_RULES), 3, self)
        self._table.setCornerButtonEnabled(False)
        self._table.setHorizontalHeaderLabels(["Enabled / Rule Name", "Matching Filter", "What It Means"])
        for c, tip in enumerate((
            "Check or uncheck to toggle this color rule on/off",
            "Display filter expression that triggers this color",
            "Plain-English explanation of this traffic category",
        )):
            hi = self._table.horizontalHeaderItem(c)
            if hi is not None:
                hi.setToolTip(tip)
        hdr = self._table.horizontalHeader()
        if hdr is not None:
            hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setAccessibleName("Color Coding Rules Legend Table")

        for idx, rule in enumerate(DEFAULT_COLOR_RULES):
            brushes = palette.brushes_for_rule(idx)
            c0 = QTableWidgetItem(rule.name)
            c0.setFlags(c0.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            c0.setCheckState(
                Qt.CheckState.Unchecked if idx in self._disabled else Qt.CheckState.Checked
            )
            c1 = QTableWidgetItem(rule.filter_expr)
            c2 = QTableWidgetItem(rule.description)
            if brushes is not None:
                c0.setBackground(brushes[0])
                c0.setForeground(brushes[1])
            self._table.setItem(idx, 0, c0)
            self._table.setItem(idx, 1, c1)
            self._table.setItem(idx, 2, c2)
        layout.addWidget(self._table, 1)

        close_btn = QPushButton("Apply & Close")
        close_btn.setObjectName("secPrimaryBtn")
        close_btn.setToolTip("Apply color rule toggles and close")
        close_btn.clicked.connect(self.accept)
        layout.addWidget(close_btn)

    def disabled_rules(self) -> set[int]:
        out: set[int] = set()
        for idx in range(self._table.rowCount()):
            it = self._table.item(idx, 0)
            if it is not None and it.checkState() == Qt.CheckState.Unchecked:
                out.add(idx)
        return out


class PacketToolbar(QWidget):
    """Top capture & file toolbar for Packet Analyzer."""

    start_capture_requested = pyqtSignal()
    stop_capture_requested = pyqtSignal()
    open_file_requested = pyqtSignal()
    open_recent_requested = pyqtSignal(str)
    merge_file_requested = pyqtSignal()
    export_requested = pyqtSignal(str)  # "pcapng" | "pcap" | "csv" | "json" | "text" | "html"
    copy_summary_llm_requested = pyqtSignal()
    load_sample_requested = pyqtSignal(str)  # sample_id
    clear_requested = pyqtSignal()
    time_mode_changed = pyqtSignal(str)
    resolve_names_toggled = pyqtSignal(bool)
    refresh_interfaces_requested = pyqtSignal()
    color_rules_changed = pyqtSignal(object)  # set[int] disabled rule indices

    def __init__(self, palette: PacketPalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette
        self._capturing = False
        self._interfaces: list[CaptureInterface] = []
        self._disabled_color_rules: set[int] = set()

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(6)

        row1 = QHBoxLayout()
        row1.setSpacing(6)

        self._iface_combo = QComboBox()
        self._iface_combo.setMinimumWidth(220)
        self._iface_combo.setToolTip("Select the Windows network adapter to capture live packets from")
        self._iface_combo.setAccessibleName("Network Interface Selector")
        row1.addWidget(self._iface_combo)

        self._capture_btn = QPushButton("▶ Start Capture")
        self._capture_btn.setObjectName("secPrimaryBtn")
        self._capture_btn.setToolTip("Start or stop live packet capture on the selected Windows interface")
        self._capture_btn.clicked.connect(self._on_capture_toggle)
        row1.addWidget(self._capture_btn)

        self._bpf_input = QLineEdit()
        self._bpf_input.setMaximumWidth(175)
        self._bpf_input.setPlaceholderText("BPF (e.g. port 443)")
        self._bpf_input.setToolTip(
            "Optional BPF capture filter (applied pre-capture on tshark/Npcap/Scapy, e.g. 'port 443' or 'host 1.1.1.1')"
        )
        self._bpf_input.setAccessibleName("BPF Capture Filter Input")
        row1.addWidget(self._bpf_input)

        self._autostop_combo = QComboBox()
        self._autostop_combo.addItem("Stop: Manual", (0, 100_000))
        self._autostop_combo.addItem("Stop: 15s", (15, 100_000))
        self._autostop_combo.addItem("Stop: 30s", (30, 100_000))
        self._autostop_combo.addItem("Stop: 60s", (60, 100_000))
        self._autostop_combo.addItem("Stop: 5 min", (300, 100_000))
        self._autostop_combo.addItem("Stop: 5k pkts", (0, 5_000))
        self._autostop_combo.addItem("Stop: 25k pkts", (0, 25_000))
        self._autostop_combo.setToolTip("Automatically stop live capture after a duration or packet count")
        self._autostop_combo.setAccessibleName("Auto-Stop Capture Limit")
        row1.addWidget(self._autostop_combo)

        self._backend_pill = QLabel("Engine: Probing...")
        self._backend_pill.setObjectName("paMatchPill")
        self._backend_pill.setToolTip(
            "Active Windows capture engine (auto-selects tshark/Npcap -> Windows PktMon -> Scapy -> Raw Socket)"
        )
        row1.addWidget(self._backend_pill)

        row1.addStretch(1)

        self._open_btn = QPushButton("Open PCAP")
        self._open_btn.setObjectName("compactBtn")
        self._open_btn.setToolTip("Open an existing .pcap or .pcapng capture file from disk (Ctrl+O)")
        self._open_btn.clicked.connect(self.open_file_requested.emit)
        row1.addWidget(self._open_btn)

        self._recent_btn = QToolButton()
        self._recent_btn.setText("Recent ▾")
        self._recent_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._recent_btn.setToolTip("Quickly reopen recently viewed .pcap / .pcapng capture files")
        self._recent_menu = QMenu(self._recent_btn)
        self._recent_btn.setMenu(self._recent_menu)
        self._recent_files: list[str] = self._load_recent_files()
        self._rebuild_recent_menu()
        row1.addWidget(self._recent_btn)

        self._merge_btn = QPushButton("Merge")
        self._merge_btn.setObjectName("compactBtn")
        self._merge_btn.setToolTip("Merge another .pcap/.pcapng file chronologically into the current capture")
        self._merge_btn.clicked.connect(self.merge_file_requested.emit)
        row1.addWidget(self._merge_btn)

        self._export_btn = QToolButton()
        self._export_btn.setText("Export ▾")
        self._export_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._export_btn.setToolTip("Save displayed or all packets as PCAPNG, PCAP, CSV, JSON, Plain Text, or HTML Report (Ctrl+S)")
        exp_menu = QMenu(self._export_btn)
        for fmt, label, tip in (
            ("pcapng", "Save as PCAPNG (Wireshark native + comments)", "Save capture in PCAPNG format preserving packet comments and PktMon drop tags"),
            ("pcap", "Save as Classic PCAP", "Save capture in legacy libpcap format"),
            ("html", "Export Interactive HTML Diagnostic Report", "Export a self-contained HTML report with KPIs, findings, top processes, and latencies"),
            ("llm_md", "Export LLM Diagnostic Bundle (.md)", "Save the full capture summary, findings, and process breakdown as a Markdown file for AI analysis"),
            ("csv", "Export Packet List as CSV", "Export packet summaries to a spreadsheet-friendly CSV file"),
            ("json", "Export Packet List as JSON", "Export packet summaries as structured JSON"),
            ("text", "Export Packet List as Plain Text", "Export formatted packet table as a text report"),
        ):
            act = exp_menu.addAction(label)
            act.setToolTip(tip)
            act.triggered.connect(lambda _c=False, f=fmt: self.export_requested.emit(f))
        self._export_btn.setMenu(exp_menu)
        row1.addWidget(self._export_btn)

        self._llm_sum_btn = QPushButton("Summary → LLM")
        self._llm_sum_btn.setObjectName("compactBtn")
        self._llm_sum_btn.setToolTip("Copy a compact executive summary of the entire capture (findings, top processes, latencies) for an LLM")
        self._llm_sum_btn.clicked.connect(self.copy_summary_llm_requested.emit)
        row1.addWidget(self._llm_sum_btn)

        self._llm_preset_combo = QComboBox()
        for pid, (plabel, _inst) in LLM_PROMPT_PRESETS.items():
            self._llm_preset_combo.addItem(f"LLM: {plabel}", pid)
        self._llm_preset_combo.setToolTip("Choose the analysis focus appended to every 'Copy for LLM' export")
        self._llm_preset_combo.setAccessibleName("LLM Analysis Focus Preset")
        row1.addWidget(self._llm_preset_combo)

        self._anon_chk = QCheckBox("Anonymize LLM")
        self._anon_chk.setChecked(False)
        self._anon_chk.setToolTip("Mask private LAN IPs (192.168.x.x -> LAN_HOST_1), MAC suffixes, and Authorization/Cookie headers when copying for LLM")
        row1.addWidget(self._anon_chk)

        self._sample_btn = QToolButton()
        self._sample_btn.setText("Load Example ▾")
        self._sample_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._sample_btn.setToolTip("Load a realistic built-in sample trace to explore filters, color coding, and findings immediately")
        smp_menu = QMenu(self._sample_btn)
        for spec in SAMPLE_TRACES:
            act = smp_menu.addAction(f"[{spec.category}] {spec.title}")
            act.setToolTip(spec.description)
            act.triggered.connect(lambda _c=False, sid=spec.id: self.load_sample_requested.emit(sid))
        self._sample_btn.setMenu(smp_menu)
        row1.addWidget(self._sample_btn)

        self._time_combo = QComboBox()
        self._time_combo.addItem("Time: Relative", TIME_MODE_RELATIVE)
        self._time_combo.addItem("Time: Delta Displayed", TIME_MODE_DELTA_DISPLAYED)
        self._time_combo.addItem("Time: Delta Captured", TIME_MODE_DELTA_CAPTURED)
        self._time_combo.addItem("Time: Clock (HH:MM:SS)", TIME_MODE_TIME_OF_DAY)
        self._time_combo.addItem("Time: Epoch", TIME_MODE_EPOCH)
        self._time_combo.setToolTip("Choose how packet timestamps are displayed in the Time column")
        self._time_combo.setAccessibleName("Time Display Format")
        self._time_combo.currentIndexChanged.connect(
            lambda _i: self.time_mode_changed.emit(str(self._time_combo.currentData()))
        )
        row1.addWidget(self._time_combo)

        self._resolve_chk = QCheckBox("Resolve Names")
        self._resolve_chk.setChecked(True)
        self._resolve_chk.setToolTip("Display passively learned DNS/SNI hostnames alongside IP addresses (zero extra network traffic)")
        self._resolve_chk.toggled.connect(self.resolve_names_toggled.emit)
        row1.addWidget(self._resolve_chk)

        self._legend_btn = QPushButton("Colors")
        self._legend_btn.setObjectName("compactBtn")
        self._legend_btn.setToolTip("Open the Packet Color Coding Legend explaining what each row color means")
        self._legend_btn.clicked.connect(self._show_legend)
        row1.addWidget(self._legend_btn)

        self._clear_btn = QPushButton("Clear")
        self._clear_btn.setObjectName("compactBtn")
        self._clear_btn.setToolTip("Clear all loaded packets, findings, and streams from memory")
        self._clear_btn.clicked.connect(self.clear_requested.emit)
        row1.addWidget(self._clear_btn)

        outer.addLayout(row1)

    def set_interfaces(self, interfaces: list[CaptureInterface]) -> None:
        self._interfaces = interfaces
        self._iface_combo.clear()
        for iface in interfaces:
            self._iface_combo.addItem(iface.display_label, iface)
        if not interfaces:
            self._iface_combo.addItem("No network interfaces detected", None)

    def selected_interface(self) -> Optional[CaptureInterface]:
        return self._iface_combo.currentData()

    def bpf_filter(self) -> str:
        return self._bpf_input.text().strip()

    def auto_stop_limits(self) -> tuple[int, int]:
        """Return `(max_seconds, max_packets)` selected in the Auto-Stop dropdown."""
        data = self._autostop_combo.currentData()
        if isinstance(data, tuple) and len(data) == 2:
            return int(data[0]), int(data[1])
        return 0, 100_000

    def anonymize_llm(self) -> bool:
        return self._anon_chk.isChecked()

    def llm_preset(self) -> str:
        return str(self._llm_preset_combo.currentData() or "general")

    def set_backend_info(self, info: BackendInfo, elevated: bool) -> None:
        self._backend_pill.setText(f"Engine: {info.display_name}")
        self._backend_pill.setToolTip(
            f"{info.detail}\n"
            f"Admin required: {'Yes' if info.requires_admin else 'No'} | "
            f"Current session: {'Administrator' if elevated else 'Standard User'}"
        )
        can_live = info.available and (elevated or not info.requires_admin)
        self._capture_btn.setEnabled(can_live or self._capturing)
        if not can_live:
            self._capture_btn.setToolTip(
                "Live capture requires Run as administrator (offline PCAP/PCAPNG files and built-in examples work without admin)."
            )

    def set_capturing(self, active: bool) -> None:
        self._capturing = active
        self._iface_combo.setEnabled(not active)
        self._bpf_input.setEnabled(not active)
        self._autostop_combo.setEnabled(not active)
        if active:
            self._capture_btn.setText("■ Stop Capture")
            self._capture_btn.setEnabled(True)
        else:
            self._capture_btn.setText("▶ Start Capture")

    def _on_capture_toggle(self) -> None:
        if self._capturing:
            self.stop_capture_requested.emit()
        else:
            self.start_capture_requested.emit()

    def _show_legend(self) -> None:
        dlg = ColorLegendDialog(self._palette, disabled_rules=self._disabled_color_rules, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._disabled_color_rules = dlg.disabled_rules()
            self.color_rules_changed.emit(set(self._disabled_color_rules))

    @staticmethod
    def _recent_path() -> Path:
        base = os.environ.get("APPDATA") or str(Path.home())
        return Path(base) / "WindowsTweaker" / "packet_recent.json"

    def _load_recent_files(self) -> list[str]:
        try:
            p = self._recent_path()
            if p.is_file():
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    return [str(x) for x in data if isinstance(x, str)][:10]
        except Exception:
            logger.warning("_load_recent_files: _recent_path() failed", exc_info=True)
        return []

    def _save_recent_files(self) -> None:
        try:
            p = self._recent_path()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(self._recent_files[:10], indent=2), encoding="utf-8")
        except Exception:
            logger.warning("_save_recent_files: _recent_path() failed", exc_info=True)

    def record_recent_file(self, path: str) -> None:
        norm = str(Path(path))
        self._recent_files = [norm] + [p for p in self._recent_files if p.lower() != norm.lower()]
        self._recent_files = self._recent_files[:10]
        self._save_recent_files()
        self._rebuild_recent_menu()

    def _rebuild_recent_menu(self) -> None:
        self._recent_menu.clear()
        if not self._recent_files:
            act = self._recent_menu.addAction("(No recent captures yet)")
            act.setEnabled(False)
            act.setToolTip("Open a .pcap or .pcapng file to populate recent captures")
            return
        for p in self._recent_files:
            act = self._recent_menu.addAction(Path(p).name)
            act.setToolTip(p)
            act.triggered.connect(lambda _c=False, path=p: self.open_recent_requested.emit(path))
        self._recent_menu.addSeparator()
        act_clr = self._recent_menu.addAction("Clear Recent List")
        act_clr.setToolTip("Remove all entries from the recent captures menu")
        act_clr.triggered.connect(self._clear_recent_files)

    def _clear_recent_files(self) -> None:
        self._recent_files.clear()
        self._save_recent_files()
        self._rebuild_recent_menu()
