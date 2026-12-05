"""Main Packet Analyzer Workspace Shell (PyQt6, zero inline stylesheets)."""
from __future__ import annotations
from core.worker import retire

from array import array
import logging
from pathlib import Path
import time
from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QDragEnterEvent, QDropEvent, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.widget_life import widget_is_valid
from modules.packet_analyzer.analysis.expert import analyze_store
from modules.packet_analyzer.analysis.stats import (
    compute_conversations,
    compute_dns_http_code_breakdown,
    compute_endpoints,
    compute_flow_sequence,
    compute_io_buckets,
    compute_packet_size_distribution,
    compute_port_usage,
    compute_process_stats,
    compute_protocol_hierarchy,
    compute_resolved_addresses,
    compute_service_response_times,
)
from modules.packet_analyzer.analysis.streams import build_streams, extract_http_objects
from modules.packet_analyzer.capture.backends import (
    CaptureManager,
    cleanup_stale_capture_temps,
    is_admin,
)
from modules.packet_analyzer.capture.base import CaptureOptions, RawPacket
from modules.packet_analyzer.capture.interfaces import list_capture_interfaces
from modules.packet_analyzer.capture.pcap_io import read_capture_file, write_pcapng_file
from modules.packet_analyzer.dissect.registry import deep_dissect, fast_dissect
from modules.packet_analyzer.dissect.tshark_bridge import (
    dissect_packet_with_tshark,
    is_tshark_available,
)
from modules.packet_analyzer.examples.generator import SAMPLE_TRACES
from modules.packet_analyzer.export.exporters import (
    anonymize_llm_text,
    apply_llm_prompt_preset,
    export_csv,
    export_html_report,
    export_json,
    export_pcap,
    export_pcapng,
    export_text,
    format_capture_summary_for_llm,
    format_filtered_view_for_llm,
    format_finding_for_llm,
    format_notes_timeline_for_llm,
    format_packet_diff_for_llm,
    format_packet_for_llm,
    format_stream_for_llm,
)
from modules.packet_analyzer.filters.engine import CompiledFilter, compile_filter
from modules.packet_analyzer.store.models import (
    EXPERT_MASK_ERROR,
    EXPERT_MASK_WARNING,
    ExpertFinding,
)
from modules.packet_analyzer.store.packet_store import PacketStore
from modules.packet_analyzer.ui.examples_tab import ExamplesGuideTab
from modules.packet_analyzer.ui.filter_bar import SmartFilterBar
from modules.packet_analyzer.ui.findings_tab import FindingsTab
from modules.packet_analyzer.ui.hex_view import HexViewWidget
from modules.packet_analyzer.ui.packet_list_view import PacketListContainer
from modules.packet_analyzer.ui.packet_model import PacketTableModel
from modules.packet_analyzer.ui.palette import PacketPalette
from modules.packet_analyzer.ui.protocol_tree import ProtocolTreeWidget
from modules.packet_analyzer.ui.stats_tab import StatisticsTab
from modules.packet_analyzer.ui.streams_tab import StreamsTab
from modules.packet_analyzer.ui.summary_banner import PacketSummaryBanner
from modules.packet_analyzer.ui.toolbar import PacketToolbar
from ui.module_intro import module_intro

logger = logging.getLogger(__name__)

_INTRO_TEXT = (
    "Wireshark-class live packet capture and protocol analyzer built for clarity: "
    "color-coded traffic, plain-English explanations for every packet and finding, "
    "simple + Wireshark filters with descriptions & autocomplete, Follow Streams, "
    "Export HTTP Objects, and 8 built-in troubleshooting examples."
)


class PacketAnalyzerShell(QWidget):
    """Complete Wireshark-class workspace widget."""

    _live_batch_ready = pyqtSignal(object)  # list[FastDissectResult]
    _live_status_msg = pyqtSignal(str)
    _live_capture_ended = pyqtSignal(str)

    def __init__(self, theme: str = "dark", parent=None) -> None:
        super().__init__(parent)
        self._palette = PacketPalette(theme)
        self.store = PacketStore()
        self.store.set_deep_dissector(deep_dissect)
        self.capture_manager = CaptureManager()
        self._findings: list[ExpertFinding] = []
        self._active_filter_expr: str = ""
        self._compiled_filter: Optional[CompiledFilter] = None
        self._source_pcap_path: Optional[Path] = None
        self._capture_worker = None
        self._thread_pool = None
        self._workers: list = []
        self._live_start_mono: float = 0.0
        self._live_total_bytes: int = 0
        self.setAcceptDrops(True)

        root = QVBoxLayout(self)
        root.setContentsMargins(10, 8, 10, 8)
        root.setSpacing(8)

        # 1. ModuleIntro (required by tooltip coverage + great onboarding)
        root.addWidget(module_intro(_INTRO_TEXT))

        # 2. Elevation Notice Banner (shown only when unelevated)
        self._elev_banner = QFrame()
        self._elev_banner.setObjectName("secNoticeBanner")
        eb_lay = QHBoxLayout(self._elev_banner)
        eb_lay.setContentsMargins(10, 6, 10, 6)
        eb_lbl = QLabel(
            "Offline PCAP/PCAPNG analysis and all 8 built-in example traces work without Administrator rights. "
            "For Live Capture (Windows PktMon / Raw Socket / Admin Npcap), launch WinClientTool as Administrator."
        )
        eb_lbl.setWordWrap(True)
        eb_lay.addWidget(eb_lbl)
        self._elev_banner.setVisible(not is_admin())
        root.addWidget(self._elev_banner)

        # 3. Toolbar
        self.toolbar = PacketToolbar(self._palette, self)
        root.addWidget(self.toolbar)

        # 4. Smart Filter Bar
        self.filter_bar = SmartFilterBar(self.store, self)
        root.addWidget(self.filter_bar)

        # 5. Main Workspace Tabs
        self.tabs = QTabWidget()
        self.tabs.setAccessibleName("Packet Analyzer Workspace Tabs")

        # Tab 1: Packets (Onboarding Bar + Plain-English Banner + Packet List + Protocol Tree / Hex Inspector)
        packets_page = QWidget()
        pp_lay = QVBoxLayout(packets_page)
        pp_lay.setContentsMargins(4, 4, 4, 4)
        pp_lay.setSpacing(6)

        self._empty_bar = QFrame(packets_page)
        self._empty_bar.setObjectName("paSampleCard")
        eb_row = QHBoxLayout(self._empty_bar)
        eb_row.setContentsMargins(10, 6, 10, 6)
        eb_row.setSpacing(8)
        eb_title = QLabel("Quick Start — no packets loaded yet:")
        eb_title.setObjectName("secCardTitle")
        eb_row.addWidget(eb_title)
        for btn_txt, btn_tip, btn_cb in (
            ("▶ Start Live Capture", "Begin capturing live packets on the selected Windows adapter", self.start_live_capture),
            ("📂 Open PCAP / PCAPNG", "Open an existing Wireshark or PktMon capture file from disk", self.open_capture_dialog),
            ("🧪 Load All-in-One Example", "Load the built-in multi-protocol troubleshooting trace immediately", lambda: self.load_sample_trace("all_in_one")),
        ):
            qb = QPushButton(btn_txt)
            qb.setObjectName("secPrimaryBtn" if "Example" in btn_txt else "compactBtn")
            qb.setToolTip(btn_tip)
            qb.clicked.connect(btn_cb)
            eb_row.addWidget(qb)
        eb_row.addStretch(1)
        pp_lay.addWidget(self._empty_bar)

        self.summary_banner = PacketSummaryBanner(packets_page)
        pp_lay.addWidget(self.summary_banner)

        v_split = QSplitter(Qt.Orientation.Vertical)
        self.packet_model = PacketTableModel(self.store, self._palette, self)
        self.packet_list = PacketListContainer(self.store, self.packet_model, v_split)
        v_split.addWidget(self.packet_list)

        bottom_split = QSplitter(Qt.Orientation.Horizontal)
        self.protocol_tree = ProtocolTreeWidget(bottom_split)
        self.hex_view = HexViewWidget(self._palette, bottom_split)
        bottom_split.addWidget(self.protocol_tree)
        bottom_split.addWidget(self.hex_view)
        bottom_split.setSizes([580, 420])
        v_split.addWidget(bottom_split)
        v_split.setSizes([380, 260])
        pp_lay.addWidget(v_split, 1)

        self.tabs.addTab(packets_page, "Packets")
        self.tabs.setTabToolTip(0, "3-pane packet inspector: color-coded Packet List, Protocol Tree, and Hex/ASCII Bytes")

        # Tab 2: Findings & Diagnostics
        self.findings_tab = FindingsTab(self)
        self.tabs.addTab(self.findings_tab, "Findings & Diagnostics")
        self.tabs.setTabToolTip(1, "Automated plain-English error & performance findings with 1-click packet filtering")

        # Tab 3: Streams & Objects
        self.streams_tab = StreamsTab(self._palette, self)
        self.tabs.addTab(self.streams_tab, "Streams & Objects")
        self.tabs.setTabToolTip(2, "Follow TCP/UDP/HTTP/TLS/DNS conversations and export reconstructed HTTP objects")

        # Tab 4: Statistics & IO Graph
        self.stats_tab = StatisticsTab(self._palette, self)
        self.tabs.addTab(self.stats_tab, "Statistics & IO Graph")
        self.tabs.setTabToolTip(3, "Traffic IO Graph, Protocol Hierarchy, Conversations, Endpoints, Service Response Time, and Flow")

        # Tab 5: Examples & Filter Guide
        self.examples_tab = ExamplesGuideTab(self)
        self.tabs.addTab(self.examples_tab, "Examples & Filter Guide")
        self.tabs.setTabToolTip(4, "8 built-in interactive sample traces and a searchable filter & shortcut cheat sheet")

        root.addWidget(self.tabs, 1)

        # 6. Bottom Status Strip + Clickable Health Pills
        status_row = QHBoxLayout()
        status_row.setContentsMargins(0, 0, 0, 0)
        status_row.setSpacing(6)
        self._status_lbl = QLabel("Ready — click 'Load Example' to explore immediately, Open a PCAP/PCAPNG, or Start Live Capture.")
        self._status_lbl.setObjectName("secSectionMeta")
        status_row.addWidget(self._status_lbl, 1)

        self._err_pill = QPushButton("Errors: 0")
        self._err_pill.setObjectName("compactBtn")
        self._err_pill.setToolTip("Click to filter only error packets in this capture")
        self._err_pill.clicked.connect(lambda: self._apply_filter_and_show_packets("errors"))
        status_row.addWidget(self._err_pill)

        self._warn_pill = QPushButton("Warnings: 0")
        self._warn_pill.setObjectName("compactBtn")
        self._warn_pill.setToolTip("Click to filter only warning packets (retransmissions, slow DNS, etc.)")
        self._warn_pill.clicked.connect(lambda: self._apply_filter_and_show_packets("warnings"))
        status_row.addWidget(self._warn_pill)

        self._mark_pill = QPushButton("Marked: 0")
        self._mark_pill.setObjectName("compactBtn")
        self._mark_pill.setToolTip("Click to filter only packets you marked with Ctrl+M")
        self._mark_pill.clicked.connect(lambda: self._apply_filter_and_show_packets("marked"))
        status_row.addWidget(self._mark_pill)
        root.addLayout(status_row)

        self._wire_signals()
        self._wire_shortcuts()

    def set_thread_pool(self, pool) -> None:
        self._thread_pool = pool

    def set_theme(self, theme: str) -> None:
        self._palette.set_theme(theme)
        self.packet_model.refresh_colors()
        self.hex_view.viewport().update()
        self.stats_tab.refresh_theme()

    def probe_environment(self) -> None:
        """Probe available Windows capture backends, network interfaces, and prune stale temp captures."""
        cleanup_stale_capture_temps(max_age_hours=24.0)
        best = self.capture_manager.select_best()
        elev = is_admin()
        self._elev_banner.setVisible(not elev)
        self.toolbar.set_backend_info(best, elevated=elev)
        tshark_path = best.binary_path if best.id == "tshark" else None
        ifaces = list_capture_interfaces(tshark_path=tshark_path)
        self.toolbar.set_interfaces(ifaces)

    def _wire_signals(self) -> None:
        self.toolbar.start_capture_requested.connect(self.start_live_capture)
        self.toolbar.stop_capture_requested.connect(self.stop_live_capture)
        self.toolbar.open_file_requested.connect(self.open_capture_dialog)
        self.toolbar.open_recent_requested.connect(self._open_capture_path)
        self.toolbar.merge_file_requested.connect(self.merge_capture_dialog)
        self.toolbar.export_requested.connect(self.export_dialog)
        self.toolbar.copy_summary_llm_requested.connect(self._copy_capture_summary_for_llm)
        self.toolbar.load_sample_requested.connect(self.load_sample_trace)
        self.toolbar.clear_requested.connect(self.clear_all)
        self.toolbar.time_mode_changed.connect(self.packet_model.set_time_mode)
        self.toolbar.resolve_names_toggled.connect(self.packet_model.set_resolve_names)
        self.toolbar.color_rules_changed.connect(self._on_color_rules_changed)

        self.filter_bar.filter_applied.connect(self.apply_filter)

        self.packet_list.packet_selected.connect(self._on_packet_selected)
        self.packet_list.follow_stream_requested.connect(self._follow_stream)
        self.packet_list.apply_filter_requested.connect(self._apply_filter_and_show_packets)
        self.packet_list.append_filter_requested.connect(self._append_filter)
        self.packet_list.toggle_mark_requested.connect(self._toggle_mark)
        self.packet_list.toggle_ignore_requested.connect(self._toggle_ignore)
        self.packet_list.toggle_time_ref_requested.connect(self._toggle_time_ref)
        self.packet_list.edit_comment_requested.connect(self._edit_comment)
        self.packet_list.copy_for_llm_requested.connect(self._copy_packet_for_llm)
        self.packet_list.copy_diff_llm_requested.connect(self._copy_packet_diff_for_llm)
        self.packet_list.detach_packet_requested.connect(self._open_detached_packet_window)
        self.packet_list.jump_error_requested.connect(self._jump_error)
        self.packet_list.go_to_packet_requested.connect(self._go_to_packet_dialog)
        self.packet_list.copy_filtered_llm_requested.connect(self._copy_filtered_view_for_llm)
        self.packet_list.show_notes_requested.connect(self._show_notes_dialog)
        self.packet_list.show_properties_requested.connect(self._show_capture_properties)
        self.packet_list.show_shortcuts_requested.connect(self._show_shortcuts_dialog)

        self.summary_banner.follow_stream_requested.connect(self._follow_stream)
        self.summary_banner.filter_conversation_requested.connect(self._apply_filter_and_show_packets)
        self.summary_banner.edit_comment_requested.connect(self._edit_comment)
        self.summary_banner.copy_for_llm_requested.connect(self._copy_packet_for_llm)

        self.protocol_tree.byte_range_selected.connect(self.hex_view.set_highlight)
        self.protocol_tree.apply_filter_requested.connect(self._apply_filter_and_show_packets)
        self.protocol_tree.append_filter_requested.connect(self._append_filter)
        self.protocol_tree.tshark_enrich_requested.connect(self._enrich_current_with_tshark)
        self.hex_view.byte_clicked.connect(self.protocol_tree.select_byte_offset)

        self.findings_tab.isolate_filter_requested.connect(self._apply_filter_and_show_packets)
        self.findings_tab.jump_to_frame_requested.connect(self._jump_to_frame)
        self.findings_tab.copy_for_llm_requested.connect(self._copy_finding_for_llm)

        self.streams_tab.filter_stream_requested.connect(self._apply_filter_and_show_packets)
        self.streams_tab.copy_stream_for_llm_requested.connect(self._copy_stream_for_llm)
        self.stats_tab.jump_to_time_requested.connect(self._jump_to_time_offset)
        self.stats_tab.apply_filter_requested.connect(self._apply_filter_and_show_packets)
        self.stats_tab.jump_to_frame_requested.connect(self._jump_to_frame)

        self.examples_tab.load_sample_requested.connect(self.load_sample_trace)
        self.examples_tab.export_sample_requested.connect(self._export_sample_pcapng)
        self.examples_tab.try_filter_requested.connect(self._apply_filter_and_show_packets)

        self._live_batch_ready.connect(self._on_live_batch)
        self._live_status_msg.connect(self._status_lbl.setText)
        self._live_capture_ended.connect(self._on_live_capture_ended)

    def _wire_shortcuts(self) -> None:
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self.packet_list.show_find_bar)
        QShortcut(QKeySequence("Ctrl+L"), self, activated=self.filter_bar.focus_input)
        QShortcut(QKeySequence("Ctrl+O"), self, activated=self.open_capture_dialog)
        QShortcut(QKeySequence("Ctrl+S"), self, activated=lambda: self.export_dialog("pcapng"))
        QShortcut(QKeySequence("Ctrl+M"), self, activated=self._toggle_current_mark)
        QShortcut(QKeySequence("Ctrl+D"), self, activated=self._toggle_current_ignore)
        QShortcut(QKeySequence("Ctrl+T"), self, activated=self._toggle_current_time_ref)
        QShortcut(QKeySequence("Ctrl+G"), self, activated=self._go_to_packet_dialog)
        QShortcut(QKeySequence("F8"), self, activated=lambda: self._jump_error(1))
        QShortcut(QKeySequence("Shift+F8"), self, activated=lambda: self._jump_error(-1))
        QShortcut(QKeySequence("Ctrl+Shift+C"), self, activated=self._copy_current_for_llm)
        QShortcut(QKeySequence("Ctrl+Shift+E"), self, activated=self._ask_about_top_error)
        QShortcut(QKeySequence("Ctrl+Shift+N"), self, activated=lambda: self._jump_marked(1))
        QShortcut(QKeySequence("Ctrl+Shift+P"), self, activated=lambda: self._jump_marked(-1))
        QShortcut(QKeySequence("Ctrl+="), self, activated=lambda: self._zoom_fonts(1))
        QShortcut(QKeySequence("Ctrl++"), self, activated=lambda: self._zoom_fonts(1))
        QShortcut(QKeySequence("Ctrl+-"), self, activated=lambda: self._zoom_fonts(-1))
        QShortcut(QKeySequence("Ctrl+0"), self, activated=self._reset_fonts)
        QShortcut(QKeySequence("F1"), self, activated=self._show_shortcuts_dialog)

    # ------------------------------------------------------------------
    # Drag-and-Drop PCAP / PCAPNG
    # ------------------------------------------------------------------
    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        md = event.mimeData()
        if md is not None and md.hasUrls():
            for url in md.urls():
                if url.isLocalFile() and url.toLocalFile().lower().endswith((".pcapng", ".pcap", ".cap")):
                    event.acceptProposedAction()
                    return
        super().dragEnterEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        md = event.mimeData()
        if md is not None and md.hasUrls():
            paths = [
                url.toLocalFile()
                for url in md.urls()
                if url.isLocalFile() and url.toLocalFile().lower().endswith((".pcapng", ".pcap", ".cap"))
            ]
            if len(paths) == 1:
                self._open_capture_path(paths[0])
                event.acceptProposedAction()
                return
            if len(paths) > 1:
                try:
                    merged: list[RawPacket] = []
                    for p in paths:
                        merged.extend(read_capture_file(p))
                    merged.sort(key=lambda r: r.timestamp)
                    self.load_raw_packets(merged, f"Merged {len(paths)} files")
                    event.acceptProposedAction()
                    return
                except Exception as exc:
                    QMessageBox.warning(self, "Could Not Merge Dropped Captures", str(exc))
        super().dropEvent(event)

    # ------------------------------------------------------------------
    # Ingest, Analysis & Filtering
    # ------------------------------------------------------------------
    def load_raw_packets(self, raw_packets: list[RawPacket], source_label: str) -> None:
        self.store.clear()
        batch = [fast_dissect(rp) for rp in raw_packets]
        self.store.append_batch(batch)
        self._empty_bar.setVisible(len(self.store) == 0)
        self._recompute_analysis()
        self.filter_bar.clear_filter()
        self._status_lbl.setText(
            f"Loaded {len(self.store):,} packets from {source_label} — {len(self._findings)} findings detected."
        )
        self.tabs.setCurrentIndex(0)
        if len(self.store) > 0:
            self.packet_list.select_store_index(0)

    def _recompute_analysis(self) -> None:
        self._findings = analyze_store(self.store)
        streams = build_streams(self.store)
        http_objs = extract_http_objects(self.store)

        self.findings_tab.set_findings(self._findings, len(self.store))
        self.tabs.setTabText(1, f"Findings & Diagnostics ({len(self._findings)})")
        self.streams_tab.set_data(streams, http_objs)
        self.stats_tab.set_stats(
            compute_io_buckets(self.store),
            compute_protocol_hierarchy(self.store),
            compute_conversations(self.store),
            compute_endpoints(self.store),
            compute_service_response_times(self.store),
            compute_flow_sequence(self.store),
            compute_process_stats(self.store),
            compute_packet_size_distribution(self.store),
            compute_resolved_addresses(self.store),
            compute_port_usage(self.store),
            compute_dns_http_code_breakdown(self.store),
        )
        self.packet_model.refresh_colors()
        self._update_health_pills()

    def _update_health_pills(self) -> None:
        errs = sum(1 for m in self.store.expert_masks if m & EXPERT_MASK_ERROR)
        warns = sum(1 for m in self.store.expert_masks if m & EXPERT_MASK_WARNING)
        self._err_pill.setText(f"Errors: {errs}")
        self._warn_pill.setText(f"Warnings: {warns}")
        self._mark_pill.setText(f"Marked: {len(self.store.marked)}")

    def apply_filter(self, expr: str) -> None:
        self._active_filter_expr = expr.strip()
        if not self._active_filter_expr:
            self._compiled_filter = None
            self.packet_model.reset_to_all()
        else:
            try:
                cf = compile_filter(self._active_filter_expr)
                self._compiled_filter = cf
                matched = cf.match_indices(self.store)
                self.packet_model.set_visible_indices(matched)
            except ValueError as exc:
                self._status_lbl.setText(f"Filter error: {exc}")
                return
        self.filter_bar.set_match_counts(self.packet_model.rowCount(), len(self.store))
        if self.packet_model.rowCount() > 0:
            self.packet_list.table.selectRow(0)
        else:
            self._on_packet_selected(-1)

    def _apply_filter_and_show_packets(self, expr: str) -> None:
        self.tabs.setCurrentIndex(0)
        self.filter_bar.set_and_apply(expr)

    def _append_filter(self, combinator: str, expr: str) -> None:
        cur = self.filter_bar.current_text()
        combined = f"({cur}) {combinator} ({expr})" if cur else expr
        self._apply_filter_and_show_packets(combined)

    def _jump_to_frame(self, frame_number: int) -> None:
        self.tabs.setCurrentIndex(0)
        self.filter_bar.clear_filter()
        self.packet_list.select_store_index(max(0, frame_number - 1))

    def _jump_to_time_offset(self, rel_seconds: float) -> None:
        if len(self.store) == 0:
            return
        t0 = self.store.first_timestamp
        target = t0 + rel_seconds
        best_idx = 0
        for i in range(len(self.store)):
            if self.store.timestamps[i] >= target:
                best_idx = i
                break
        self._jump_to_frame(best_idx + 1)
        self._status_lbl.setText(f"Jumped to Frame #{best_idx + 1} at {rel_seconds:.2f}s from IO Graph.")

    def _go_to_packet_dialog(self) -> None:
        if len(self.store) == 0:
            return
        num, ok = QInputDialog.getInt(
            self, "Go To Packet", f"Frame number (1 - {len(self.store)}):", 1, 1, len(self.store), 1
        )
        if ok:
            self._jump_to_frame(num)

    def _jump_error(self, direction: int) -> None:
        rows = self.packet_model.rowCount()
        if rows == 0:
            return
        cur = self.packet_list.table.currentIndex().row() if self.packet_list.table.currentIndex().isValid() else -1
        for step in range(1, rows + 1):
            r = (cur + direction * step) % rows
            s_idx = self.packet_model.store_index_for_row(r)
            if s_idx >= 0 and (self.store.expert_masks[s_idx] & (EXPERT_MASK_ERROR | EXPERT_MASK_WARNING)):
                self.packet_list.table.selectRow(r)
                self._status_lbl.setText(f"Jumped to finding on Frame #{s_idx + 1}")
                return
        self._status_lbl.setText("No error or warning packets in current view.")

    def _jump_marked(self, direction: int) -> None:
        rows = self.packet_model.rowCount()
        if rows == 0 or not self.store.marked:
            self._status_lbl.setText("No marked packets (press Ctrl+M to mark any packet).")
            return
        cur = self.packet_list.table.currentIndex().row() if self.packet_list.table.currentIndex().isValid() else -1
        for step in range(1, rows + 1):
            r = (cur + direction * step) % rows
            s_idx = self.packet_model.store_index_for_row(r)
            if s_idx in self.store.marked:
                self.packet_list.table.selectRow(r)
                self._status_lbl.setText(f"Jumped to marked Frame #{s_idx + 1}")
                return

    def _on_color_rules_changed(self, disabled: set[int]) -> None:
        self.store.recompute_colors(disabled)
        self.packet_model.refresh_colors()
        self._status_lbl.setText(f"Updated color rules ({14 - len(disabled)}/14 active).")

    def _enrich_current_with_tshark(self) -> None:
        s_idx = self.packet_list.current_store_index()
        if s_idx < 0:
            return
        if not is_tshark_available():
            self._status_lbl.setText(
                "Wireshark tshark.exe not installed — using built-in pure-Python dissectors."
            )
            return
        if not self._source_pcap_path or not self._source_pcap_path.is_file():
            self._status_lbl.setText("Export or open a PCAP/PCAPNG file to enrich a frame via tshark.")
            return
        layers = dissect_packet_with_tshark(self._source_pcap_path, s_idx + 1)
        if layers:
            self.protocol_tree.set_layers(layers)
            self._status_lbl.setText(f"Frame #{s_idx + 1} enriched with Wireshark tshark (3,000+ protocols).")
        else:
            self._status_lbl.setText(f"tshark returned no extra layers for Frame #{s_idx + 1}.")

    def _on_packet_selected(self, store_idx: int) -> None:
        if store_idx < 0 or store_idx >= len(self.store):
            self.summary_banner.set_packet(None)
            self.protocol_tree.set_layers(())
            self.hex_view.set_data(b"")
            return
        pkt = self.store.get_record(store_idx)
        self.summary_banner.set_packet(pkt, resolver=self.store.resolver)
        layers = self.store.get_layers(store_idx)
        self.protocol_tree.set_layers(layers)
        self.hex_view.set_data(pkt.raw_bytes)

    def _open_detached_packet_window(self, store_idx: int) -> None:
        if not (0 <= store_idx < len(self.store)):
            return
        pkt = self.store.get_record(store_idx)
        layers = self.store.get_layers(store_idx)
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Frame #{store_idx + 1} — {pkt.protocol} ({pkt.src} -> {pkt.dst})")
        dlg.resize(900, 600)
        lay = QVBoxLayout(dlg)
        banner = PacketSummaryBanner(dlg)
        banner.set_packet(pkt, resolver=self.store.resolver)
        lay.addWidget(banner)
        split = QSplitter(Qt.Orientation.Horizontal, dlg)
        ptree = ProtocolTreeWidget(split)
        ptree.set_layers(layers)
        hview = HexViewWidget(self._palette, split)
        hview.set_data(pkt.raw_bytes)
        ptree.byte_range_selected.connect(hview.set_highlight)
        hview.byte_clicked.connect(ptree.select_byte_offset)
        split.addWidget(ptree)
        split.addWidget(hview)
        split.setSizes([520, 380])
        lay.addWidget(split, 1)
        dlg.show()

    def _follow_stream(self, stream_id: int) -> None:
        self.tabs.setCurrentIndex(2)
        self.streams_tab.focus_stream(stream_id)

    def _toggle_current_mark(self) -> None:
        idx = self.packet_list.current_store_index()
        if idx >= 0:
            self._toggle_mark(idx)

    def _toggle_mark(self, store_idx: int) -> None:
        self.store.toggle_mark(store_idx)
        row = self.packet_model.row_for_store_index(store_idx)
        if row >= 0:
            self.packet_model.notify_row_changed(row)
        self._update_health_pills()

    def _toggle_current_ignore(self) -> None:
        idx = self.packet_list.current_store_index()
        if idx >= 0:
            self._toggle_ignore(idx)

    def _toggle_ignore(self, store_idx: int) -> None:
        ignored = self.store.toggle_ignore(store_idx)
        row = self.packet_model.row_for_store_index(store_idx)
        if row >= 0:
            self.packet_model.notify_row_changed(row)
        self._status_lbl.setText(
            f"Frame #{store_idx + 1} {'ignored (excluded from exports)' if ignored else 'restored'}."
        )

    def _toggle_current_time_ref(self) -> None:
        idx = self.packet_list.current_store_index()
        if idx >= 0:
            self._toggle_time_ref(idx)

    def _toggle_time_ref(self, store_idx: int) -> None:
        ref = self.store.toggle_time_ref(store_idx)
        self.packet_model.set_time_mode(self.packet_model._time_mode)
        if ref is not None:
            self._status_lbl.setText(f"Time Reference (*REF*) set to Frame #{ref + 1}.")
        else:
            self._status_lbl.setText("Time Reference cleared.")

    def _edit_comment(self, store_idx: int) -> None:
        if store_idx < 0 or store_idx >= len(self.store):
            return
        cur = self.store.comments.get(store_idx, "")
        text, ok = QInputDialog.getText(
            self,
            f"Packet #{store_idx + 1} Comment",
            "Note (persisted in PCAPNG export):",
            text=cur,
        )
        if ok:
            self.store.set_comment(store_idx, text)
            row = self.packet_model.row_for_store_index(store_idx)
            if row >= 0:
                self.packet_model.notify_row_changed(row)
            self._on_packet_selected(store_idx)

    def _copy_current_for_llm(self) -> None:
        idx = self.packet_list.current_store_index()
        if idx >= 0:
            self._copy_packet_for_llm(idx)

    def _copy_packet_for_llm(self, store_idx: int) -> None:
        if store_idx < 0 or store_idx >= len(self.store):
            return
        bundle = format_packet_for_llm(self.store, store_idx, findings=self._findings)
        if self.toolbar.anonymize_llm():
            bundle = anonymize_llm_text(bundle)
        bundle = apply_llm_prompt_preset(bundle, self.toolbar.llm_preset())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(bundle)
        anon_tag = " [Anonymized]" if self.toolbar.anonymize_llm() else ""
        self._status_lbl.setText(
            f"Copied Frame #{store_idx + 1}{anon_tag} (~{len(bundle) // 4} tokens) to clipboard for LLM."
        )

    def _copy_packet_diff_for_llm(self, idx_a: int, idx_b: int) -> None:
        if not (0 <= idx_a < len(self.store) and 0 <= idx_b < len(self.store)):
            return
        bundle = format_packet_diff_for_llm(
            self.store, idx_a, idx_b, anonymize=self.toolbar.anonymize_llm()
        )
        bundle = apply_llm_prompt_preset(bundle, self.toolbar.llm_preset())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(bundle)
        self._status_lbl.setText(
            f"Copied Packet Diff (Frame #{idx_a + 1} vs #{idx_b + 1}, ~{len(bundle) // 4} tokens) to clipboard for LLM."
        )

    def _zoom_fonts(self, delta: int) -> None:
        self.packet_list.adjust_font_size(delta)
        self.hex_view.adjust_font_size(delta)
        self._status_lbl.setText("Zoomed Packet List & Hex View font size (Ctrl+0 to reset).")

    def _reset_fonts(self) -> None:
        self.packet_list.reset_font_size()
        self.hex_view.reset_font_size()
        self._status_lbl.setText("Reset Packet List & Hex View font size to default.")

    def _copy_finding_for_llm(self, finding: ExpertFinding) -> None:
        bundle = format_finding_for_llm(finding, self.store)
        if self.toolbar.anonymize_llm():
            bundle = anonymize_llm_text(bundle)
        bundle = apply_llm_prompt_preset(bundle, self.toolbar.llm_preset())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(bundle)
        self._status_lbl.setText(f"Copied Finding '{finding.title}' (~{len(bundle) // 4} tokens) to clipboard for LLM.")

    def _ask_about_top_error(self) -> None:
        if not self._findings:
            self._status_lbl.setText("No automated findings detected in the current capture.")
            return
        top = self._findings[0]
        self._copy_finding_for_llm(top)
        if top.frame_numbers:
            self._jump_to_frame(top.frame_numbers[0])
        self._status_lbl.setText(
            f"Jumped to top finding '{top.title}' (Frame #{top.frame_numbers[0] if top.frame_numbers else 1}) and copied LLM bundle."
        )

    def _copy_stream_for_llm(self, stream) -> None:
        bundle = format_stream_for_llm(stream, self.store)
        if self.toolbar.anonymize_llm():
            bundle = anonymize_llm_text(bundle)
        bundle = apply_llm_prompt_preset(bundle, self.toolbar.llm_preset())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(bundle)
        self._status_lbl.setText(f"Copied Stream #{stream.stream_id} (~{len(bundle) // 4} tokens) to clipboard for LLM.")

    def _copy_capture_summary_for_llm(self) -> None:
        if len(self.store) == 0:
            self._status_lbl.setText("Load or capture packets first before copying a capture summary.")
            return
        bundle = format_capture_summary_for_llm(
            self.store, self._findings, anonymize=self.toolbar.anonymize_llm()
        )
        bundle = apply_llm_prompt_preset(bundle, self.toolbar.llm_preset())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(bundle)
        anon_tag = " [Anonymized]" if self.toolbar.anonymize_llm() else ""
        self._status_lbl.setText(
            f"Copied Full Capture Summary{anon_tag} (~{len(bundle) // 4} tokens) to clipboard for LLM."
        )

    def _copy_filtered_view_for_llm(self) -> None:
        vis = list(self.packet_model.visible_indices())
        if not vis:
            self._status_lbl.setText("No displayed packets to copy.")
            return
        bundle = format_filtered_view_for_llm(
            self.store,
            vis,
            filter_expr=self._active_filter_expr,
            anonymize=self.toolbar.anonymize_llm(),
        )
        bundle = apply_llm_prompt_preset(bundle, self.toolbar.llm_preset())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(bundle)
        self._status_lbl.setText(
            f"Copied {min(len(vis), 30)} filtered packets (~{len(bundle) // 4} tokens) to clipboard for LLM."
        )

    def _show_notes_dialog(self) -> None:
        indices = sorted(set(self.store.marked) | set(self.store.comments.keys()))
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Packet Notes & Bookmarks ({len(indices)})")
        dlg.resize(780, 420)
        lay = QVBoxLayout(dlg)

        tbl = QTableWidget(len(indices), 5, dlg)
        tbl.setCornerButtonEnabled(False)
        tbl.setHorizontalHeaderLabels(["Frame", "Time (s)", "Endpoints", "Protocol", "Note / Bookmark"])
        for c, tip in enumerate((
            "Frame number (double-click row to jump)",
            "Relative timestamp in seconds",
            "Source -> Destination",
            "Protocol",
            "Bookmark star and user note",
        )):
            hi = tbl.horizontalHeaderItem(c)
            if hi is not None:
                hi.setToolTip(tip)
        hh = tbl.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        tbl.setToolTip("Double-click any row to jump directly to that frame in the Packet List")

        t0 = self.store.first_timestamp
        for r, idx in enumerate(indices):
            if not (0 <= idx < len(self.store)):
                continue
            note = ("★ " if idx in self.store.marked else "") + self.store.comments.get(idx, "")
            vals = (
                f"#{idx + 1}",
                f"{self.store.timestamps[idx] - t0:.4f}",
                f"{self.store.srcs[idx]} -> {self.store.dsts[idx]}",
                self.store.protocols[idx],
                note or self.store.infos[idx],
            )
            for c, v in enumerate(vals):
                tbl.setItem(r, c, QTableWidgetItem(v))

        def _jump_row(row: int, _col: int) -> None:
            if 0 <= row < len(indices):
                self._jump_to_frame(indices[row] + 1)
                dlg.accept()

        tbl.cellDoubleClicked.connect(_jump_row)
        lay.addWidget(tbl, 1)

        btn_row = QHBoxLayout()
        copy_btn = QPushButton("Copy Incident Timeline for LLM")
        copy_btn.setObjectName("secPrimaryBtn")
        copy_btn.setToolTip("Copy all marked and commented packets as a Markdown timeline to the clipboard")

        def _copy_tl() -> None:
            md = format_notes_timeline_for_llm(self.store, anonymize=self.toolbar.anonymize_llm())
            md = apply_llm_prompt_preset(md, self.toolbar.llm_preset())
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(md)
            self._status_lbl.setText(f"Copied Incident Timeline ({len(indices)} frames) to clipboard for LLM.")

        copy_btn.clicked.connect(_copy_tl)
        btn_row.addWidget(copy_btn)
        btn_row.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.setObjectName("compactBtn")
        close_btn.setToolTip("Close the Packet Notes & Bookmarks drawer")
        close_btn.clicked.connect(dlg.accept)
        btn_row.addWidget(close_btn)
        lay.addLayout(btn_row)
        dlg.exec()

    def _show_capture_properties(self) -> None:
        n = len(self.store)
        total_b = sum(self.store.lengths)
        dur = (self.store.timestamps[-1] - self.store.first_timestamp) if n >= 2 else 0.0
        avg_len = (total_b / n) if n else 0.0
        mbps = ((total_b * 8.0) / dur / 1_000_000.0) if dur > 0 else 0.0
        errs = sum(1 for f in self._findings if f.severity == "error")
        warns = sum(1 for f in self._findings if f.severity == "warning")
        src_str = str(self._source_pcap_path) if self._source_pcap_path else "(In-memory / Live / Sample)"
        QMessageBox.information(
            self,
            "Capture File Properties",
            f"Source: {src_str}\n"
            f"Total Packets: {n:,} (Displayed: {self.packet_model.rowCount():,})\n"
            f"Marked: {len(self.store.marked)} | Ignored: {len(self.store.ignored)} | Comments: {len(self.store.comments)}\n"
            f"Total Bytes: {total_b:,} ({total_b / 1024.0:.1f} KB)\n"
            f"Average Packet Size: {avg_len:.1f} bytes\n"
            f"Capture Duration: {dur:.3f} seconds\n"
            f"Average Throughput: {mbps:.3f} Mbps\n"
            f"Automated Findings: {errs} Errors, {warns} Warnings ({len(self._findings)} total)",
        )

    def _show_shortcuts_dialog(self) -> None:
        QMessageBox.information(
            self,
            "Packet Analyzer Keyboard Shortcuts",
            "Ctrl+L            Focus Display Filter bar\n"
            "Ctrl+F            Find Packet (Text or Hex)\n"
            "Ctrl+G            Go To Packet #\n"
            "F8 / Shift+F8     Jump to Next / Previous Error or Warning\n"
            "Ctrl+Shift+N / P  Jump to Next / Previous Marked Packet\n"
            "Ctrl+Shift+C      Copy Full Packet for LLM / AI\n"
            "Ctrl+Shift+E      Jump to Top Error & Copy Finding for LLM\n"
            "Ctrl+M            Mark / Unmark Packet\n"
            "Ctrl+D            Ignore / Unignore Packet (excludes from export)\n"
            "Ctrl+T            Set / Clear Time Reference (*REF*)\n"
            "Ctrl++ / Ctrl+-   Zoom Packet List & Hex View font (Ctrl+0 reset)\n"
            "Ctrl+O            Open PCAP / PCAPNG file\n"
            "Ctrl+S            Export PCAPNG\n"
            "F1                Show this Shortcuts reference",
        )

    # ------------------------------------------------------------------
    # Sample Traces, Open, Export, Clear
    # ------------------------------------------------------------------
    def load_sample_trace(self, sample_id: str) -> None:
        self._source_pcap_path = None
        spec = next((s for s in SAMPLE_TRACES if s.id == sample_id), SAMPLE_TRACES[0])
        raws = spec.builder()
        self.load_raw_packets(raws, f"Example: {spec.title}")

    def _export_sample_pcapng(self, sample_id: str) -> None:
        spec = next((s for s in SAMPLE_TRACES if s.id == sample_id), SAMPLE_TRACES[0])
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Built-In Sample Trace", f"sample_{spec.id}.pcapng", "PCAPNG Capture (*.pcapng)"
        )
        if not path:
            return
        try:
            raws = spec.builder()
            write_pcapng_file(path, raws)
            self._status_lbl.setText(f"Saved sample '{spec.title}' ({len(raws)} packets) to {Path(path).name}.")
        except Exception as exc:
            QMessageBox.warning(self, "Could Not Save Sample", str(exc))

    def open_capture_file(self, path: str) -> None:
        """Public helper to open a capture file (used by --open-pcap CLI flag)."""
        self._open_capture_path(path)

    def _open_capture_path(self, path: str) -> None:
        try:
            raws = list(read_capture_file(path))
            self._source_pcap_path = Path(path)
            self.toolbar.record_recent_file(path)
            self.load_raw_packets(raws, Path(path).name)
        except Exception as exc:
            QMessageBox.warning(self, "Could Not Open Capture", str(exc))

    def open_capture_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open Packet Capture",
            "",
            "Packet Captures (*.pcapng *.pcap *.cap);;All Files (*.*)",
        )
        if path:
            self._open_capture_path(path)

    def merge_capture_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Merge Packet Capture Chronologically",
            "",
            "Packet Captures (*.pcapng *.pcap *.cap);;All Files (*.*)",
        )
        if not path:
            return
        try:
            new_raws = list(read_capture_file(path))
            existing = [
                RawPacket(
                    timestamp=self.store.timestamps[i],
                    raw_bytes=self.store.raw_frames[i],
                    orig_length=self.store.lengths[i],
                    link_type=self.store.link_types[i],
                    comment=self.store.comments.get(i, ""),
                    drop_reason=self.store.drop_reasons.get(i, ""),
                    process_pid=self.store.process_pids[i],
                    process_name=self.store.process_names[i],
                )
                for i in range(len(self.store))
            ]
            merged = sorted(existing + new_raws, key=lambda r: r.timestamp)
            self.load_raw_packets(merged, f"Merged + {Path(path).name}")
        except Exception as exc:
            QMessageBox.warning(self, "Could Not Merge Capture", str(exc))

    def export_dialog(self, fmt: str) -> None:
        if len(self.store) == 0:
            self._status_lbl.setText("Nothing to export — load or capture packets first.")
            return
        ext_map = {
            "pcapng": ("capture.pcapng", "PCAPNG Capture (*.pcapng)"),
            "pcap": ("capture.pcap", "Classic PCAP (*.pcap)"),
            "html": ("packet_report.html", "HTML Diagnostic Report (*.html)"),
            "llm_md": ("packet_analysis_llm.md", "Markdown Report (*.md)"),
            "csv": ("packets.csv", "CSV Spreadsheet (*.csv)"),
            "json": ("packets.json", "JSON Data (*.json)"),
            "text": ("packets.txt", "Text Report (*.txt)"),
        }
        default_name, flt = ext_map.get(fmt, ("capture.pcapng", "PCAPNG (*.pcapng)"))
        path, _ = QFileDialog.getSaveFileName(self, "Export Packets", default_name, flt)
        if not path:
            return
        vis = [i for i in self.packet_model.visible_indices() if i not in self.store.ignored]
        try:
            if fmt == "html":
                export_html_report(path, self.store, self._findings)
                self._status_lbl.setText(f"Exported HTML Diagnostic Report to {Path(path).name}.")
                return
            if fmt == "llm_md":
                md = format_capture_summary_for_llm(
                    self.store, self._findings, anonymize=self.toolbar.anonymize_llm()
                )
                md = apply_llm_prompt_preset(md, self.toolbar.llm_preset())
                Path(path).write_text(md, encoding="utf-8")
                self._status_lbl.setText(f"Exported LLM Markdown Bundle to {Path(path).name}.")
                return
            fn = {
                "pcapng": export_pcapng,
                "pcap": export_pcap,
                "csv": export_csv,
                "json": export_json,
                "text": export_text,
            }[fmt]
            count = fn(path, self.store, vis)
            self._status_lbl.setText(f"Exported {count:,} packets to {Path(path).name}.")
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", str(exc))

    def clear_all(self) -> None:
        self.stop_live_capture()
        self.store.clear()
        self._findings.clear()
        self.packet_model.reset_to_all()
        self.filter_bar.set_match_counts(0, 0)
        self.summary_banner.set_packet(None)
        self.protocol_tree.set_layers(())
        self.hex_view.set_data(b"")
        self.findings_tab.set_findings([], 0)
        self.tabs.setTabText(1, "Findings & Diagnostics")
        self.streams_tab.set_data([], [])
        self.stats_tab.set_stats([], [], [], [], [], [])
        self._empty_bar.setVisible(True)
        self._update_health_pills()
        self._status_lbl.setText("Cleared capture buffer.")

    # ------------------------------------------------------------------
    # Live Capture Orchestration
    # ------------------------------------------------------------------
    def start_live_capture(self) -> None:
        iface = self.toolbar.selected_interface()
        if iface is None:
            self._status_lbl.setText("No network interface selected.")
            return

        from core.worker import Worker

        self.store.clear()
        self.packet_model.reset_to_all()
        self.filter_bar.set_match_counts(0, 0)
        self._live_start_mono = time.monotonic()
        self._live_total_bytes = 0
        self._empty_bar.setVisible(False)
        self.toolbar.set_capturing(True)

        backend = self.capture_manager.create_backend()
        max_sec, max_pkts = self.toolbar.auto_stop_limits()
        options = CaptureOptions(
            interface=iface,
            bpf_filter=self.toolbar.bpf_filter(),
            max_seconds=max_sec,
            max_packets=max_pkts,
        )

        def _run(worker) -> str:
            def _on_batch(raws: list[RawPacket]) -> None:
                # Only drop batches if hard-cancelled (shutdown/clear), NOT on normal Stop!
                if worker.is_cancelled:
                    return
                dissected = [fast_dissect(r) for r in raws]
                self._live_batch_ready.emit(dissected)

            def _on_status(msg: str) -> None:
                if not worker.is_cancelled:
                    self._live_status_msg.emit(msg)

            try:
                self.capture_manager.run_capture(backend, options, on_batch=_on_batch, on_status=_on_status)
                pcap_p = getattr(backend, "last_pcapng_path", None)
                if pcap_p is not None:
                    self._source_pcap_path = pcap_p
                return "Capture stopped."
            except Exception as exc:
                return f"Capture error: {exc}"

        w = Worker(_run)
        w.signals.result.connect(self._live_capture_ended.emit)
        w.signals.error.connect(lambda err: self._live_capture_ended.emit(f"Capture error: {err}"))
        self._capture_worker = w
        self._workers.append(w)
        pool = self._thread_pool
        if pool is not None:
            pool.start(w)
        else:
            from PyQt6.QtCore import QThreadPool
            QThreadPool.globalInstance().start(w)

    def stop_live_capture(self, hard_cancel: bool = False) -> None:
        # Stop the backend gracefully so PktMon/tshark can flush & emit their final PCAPNG batch!
        self.capture_manager.stop_active()
        if hard_cancel and self._capture_worker is not None:
            retire([self._capture_worker])  # keeps it alive until its own finished
            self._capture_worker = None
        self.toolbar.set_capturing(False)

    def _on_live_batch(self, dissected_batch: list) -> None:
        if not widget_is_valid(self):
            return
        start, end = self.store.append_batch(dissected_batch)
        self._live_total_bytes += sum(self.store.lengths[i] for i in range(start, end))
        cf = self._compiled_filter
        if cf is None:
            self.packet_model.append_visible_range(start, end)
        else:
            matched = [i for i in range(start, end) if cf.matches(self.store, i)]
            self.packet_model.append_visible_indices(matched)
        if self.packet_list.auto_scroll_enabled():
            self.packet_list.table.scrollToBottom()
        total_n = len(self.store)
        self.filter_bar.set_match_counts(self.packet_model.rowCount(), total_n)
        elapsed = max(0.1, time.monotonic() - self._live_start_mono)
        pps = total_n / elapsed
        kbps = (self._live_total_bytes / 1024.0) / elapsed
        self._status_lbl.setText(
            f"Capturing live: {total_n:,} packets | {pps:.1f} pkts/s | {kbps:.1f} KB/s ({self._live_total_bytes / 1024.0:.1f} KB total)"
        )

    def _on_live_capture_ended(self, message: str) -> None:
        if not widget_is_valid(self):
            return
        self.toolbar.set_capturing(False)
        self._capture_worker = None
        if len(self.store) > 0:
            self._recompute_analysis()
            self.apply_filter(self._active_filter_expr)
        self._status_lbl.setText(f"{message} ({len(self.store):,} packets, {len(self._findings)} findings)")

    def shutdown(self) -> None:
        self.stop_live_capture(hard_cancel=True)
        for w in self._workers:
            w.cancel()
        self._workers.clear()
