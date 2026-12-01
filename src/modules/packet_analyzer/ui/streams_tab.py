"""Follow Streams Tab (TCP/UDP/HTTP/TLS/DNS) + Export HTTP Objects."""
from __future__ import annotations

import html
from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QPixmap
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from modules.packet_analyzer.analysis.streams import format_hex_dump
from modules.packet_analyzer.export.exporters import (
    export_all_http_objects,
    export_http_object,
    export_stream_text,
    pretty_format_http_payload,
)
from modules.packet_analyzer.store.models import ExtractedHttpObject, StreamData
from modules.packet_analyzer.ui.palette import PacketPalette


class StreamsTab(QWidget):
    """Stream reassembly viewer and Export HTTP Objects browser."""

    filter_stream_requested = pyqtSignal(str)
    copy_stream_for_llm_requested = pyqtSignal(object)  # StreamData

    def __init__(self, palette: PacketPalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette
        self._streams: list[StreamData] = []
        self._http_objects: list[ExtractedHttpObject] = []
        self._current_stream: Optional[StreamData] = None

        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(6)

        self._sub_tabs = QTabWidget()
        self._sub_tabs.setAccessibleName("Streams and Objects Sub-Tabs")

        # Sub-tab 1: Follow Streams
        stream_page = QWidget()
        sp_lay = QVBoxLayout(stream_page)
        sp_lay.setContentsMargins(4, 4, 4, 4)

        top_bar = QHBoxLayout()
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Filter streams by endpoint, protocol, process, or summary...")
        self._search_input.setToolTip("Filter the list of reconstructed conversations")
        self._search_input.setAccessibleName("Streams Filter Input")
        self._search_input.textChanged.connect(self._render_stream_list)
        top_bar.addWidget(self._search_input, 1)

        self._mode_combo = QComboBox()
        self._mode_combo.addItem("View: UTF-8 / ASCII", "ascii")
        self._mode_combo.addItem("View: Pretty HTTP / JSON (Gzip)", "pretty")
        self._mode_combo.addItem("View: Hex Dump", "hex")
        self._mode_combo.addItem("View: Raw Hex", "raw")
        self._mode_combo.setToolTip("Choose how stream payload bytes are rendered")
        self._mode_combo.setAccessibleName("Stream View Mode")
        self._mode_combo.currentIndexChanged.connect(self._render_selected_stream)
        top_bar.addWidget(self._mode_combo)

        self._dir_combo = QComboBox()
        self._dir_combo.addItem("Dir: Both", "both")
        self._dir_combo.addItem("Dir: Client -> Server", "client_to_server")
        self._dir_combo.addItem("Dir: Server -> Client", "server_to_client")
        self._dir_combo.setToolTip("Show entire conversation or isolate Client-only / Server-only payloads")
        self._dir_combo.setAccessibleName("Stream Direction Filter")
        self._dir_combo.currentIndexChanged.connect(self._render_selected_stream)
        top_bar.addWidget(self._dir_combo)

        self._iso_btn = QPushButton("Filter in Packets")
        self._iso_btn.setObjectName("compactBtn")
        self._iso_btn.setEnabled(False)
        self._iso_btn.setToolTip("Switch to Packets tab and show only packets belonging to this stream")
        self._iso_btn.clicked.connect(self._on_filter_stream)
        top_bar.addWidget(self._iso_btn)

        self._excl_btn = QPushButton("Filter Out")
        self._excl_btn.setObjectName("compactBtn")
        self._excl_btn.setEnabled(False)
        self._excl_btn.setToolTip("Switch to Packets tab and hide all packets belonging to this stream")
        self._excl_btn.clicked.connect(self._on_filter_out_stream)
        top_bar.addWidget(self._excl_btn)

        self._find_stream = QLineEdit()
        self._find_stream.setMaximumWidth(160)
        self._find_stream.setPlaceholderText("Find in stream...")
        self._find_stream.setToolTip("Search for text inside the currently displayed stream payload")
        self._find_stream.setAccessibleName("Find in Stream Input")
        self._find_stream.returnPressed.connect(self._on_find_in_stream)
        top_bar.addWidget(self._find_stream)

        self._llm_btn = QPushButton("Copy for LLM")
        self._llm_btn.setObjectName("compactBtn")
        self._llm_btn.setEnabled(False)
        self._llm_btn.setToolTip("Copy this reassembled conversation formatted as Markdown ready to paste into an LLM")
        self._llm_btn.clicked.connect(self._on_copy_stream_llm)
        top_bar.addWidget(self._llm_btn)

        self._save_btn = QPushButton("Save Stream...")
        self._save_btn.setObjectName("compactBtn")
        self._save_btn.setEnabled(False)
        self._save_btn.setToolTip("Export the reassembled stream conversation to a text file")
        self._save_btn.clicked.connect(self._on_save_stream)
        top_bar.addWidget(self._save_btn)

        self._save_raw_btn = QPushButton("Save Raw .bin...")
        self._save_raw_btn.setObjectName("compactBtn")
        self._save_raw_btn.setEnabled(False)
        self._save_raw_btn.setToolTip("Export the raw concatenated payload bytes of the current direction to a binary .bin file")
        self._save_raw_btn.clicked.connect(self._on_save_raw_stream)
        top_bar.addWidget(self._save_raw_btn)

        self._prev_stream_btn = QPushButton("◀")
        self._prev_stream_btn.setObjectName("compactBtn")
        self._prev_stream_btn.setToolTip("Jump to previous stream in the list")
        self._prev_stream_btn.clicked.connect(lambda: self._step_stream(-1))
        top_bar.addWidget(self._prev_stream_btn)

        self._next_stream_btn = QPushButton("▶")
        self._next_stream_btn.setObjectName("compactBtn")
        self._next_stream_btn.setToolTip("Jump to next stream in the list")
        self._next_stream_btn.clicked.connect(lambda: self._step_stream(1))
        top_bar.addWidget(self._next_stream_btn)
        sp_lay.addLayout(top_bar)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self._stream_table = QTableWidget(0, 6)
        self._stream_table.setCornerButtonEnabled(False)
        self._stream_table.setHorizontalHeaderLabels(
            ["Stream", "Protocol", "Client <-> Server", "Packets", "Bytes", "Summary"]
        )
        for c, tip in enumerate((
            "Stream index number",
            "Detected highest-level protocol",
            "Client and server IP:port endpoints",
            "Total packets in this conversation",
            "Total payload bytes transferred",
            "Brief summary (HTTP URL, TLS SNI, DNS query, etc.)",
        )):
            hi = self._stream_table.horizontalHeaderItem(c)
            if hi is not None:
                hi.setToolTip(tip)
        hh = self._stream_table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self._stream_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._stream_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._stream_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._stream_table.setAccessibleName("Reassembled Streams Table")
        self._stream_table.setToolTip("Select a conversation to view its reassembled payload on the right")
        self._stream_table.currentCellChanged.connect(self._on_stream_row_changed)
        splitter.addWidget(self._stream_table)

        self._viewer = QTextEdit()
        self._viewer.setObjectName("mono")
        self._viewer.setReadOnly(True)
        self._viewer.setPlaceholderText("Select a TCP, UDP, HTTP, TLS, or DNS stream to inspect its reassembled conversation.")
        self._viewer.setAccessibleName("Follow Stream Payload Viewer")
        self._viewer.setToolTip("Reassembled Client->Server and Server->Client payload turns")
        splitter.addWidget(self._viewer)
        splitter.setSizes([440, 560])
        sp_lay.addWidget(splitter, 1)

        self._sub_tabs.addTab(stream_page, "Follow Streams")
        self._sub_tabs.setTabToolTip(0, "Inspect reassembled TCP, UDP, HTTP, TLS, and DNS conversations")

        # Sub-tab 2: Export HTTP Objects
        obj_page = QWidget()
        op_lay = QVBoxLayout(obj_page)
        op_lay.setContentsMargins(4, 4, 4, 4)

        obj_bar = QHBoxLayout()
        obj_bar.addWidget(QLabel("Reconstructed HTTP response bodies (HTML, JSON, files) found in this capture:"))
        obj_bar.addStretch(1)
        self._save_obj_btn = QPushButton("Save Selected Object...")
        self._save_obj_btn.setObjectName("secPrimaryBtn")
        self._save_obj_btn.setEnabled(False)
        self._save_obj_btn.setToolTip("Save the selected HTTP object's raw body bytes to a file on disk")
        self._save_obj_btn.clicked.connect(self._on_save_object)
        obj_bar.addWidget(self._save_obj_btn)

        self._save_all_obj_btn = QPushButton("Export All to Folder...")
        self._save_all_obj_btn.setObjectName("compactBtn")
        self._save_all_obj_btn.setEnabled(False)
        self._save_all_obj_btn.setToolTip("Batch-save all extracted HTTP objects into a chosen folder")
        self._save_all_obj_btn.clicked.connect(self._on_save_all_objects)
        obj_bar.addWidget(self._save_all_obj_btn)
        op_lay.addLayout(obj_bar)

        self._obj_table = QTableWidget(0, 6)
        self._obj_table.setCornerButtonEnabled(False)
        self._obj_table.setHorizontalHeaderLabels(["Frame", "Host", "Filename / URI", "Content-Type", "Size", "SHA-256"])
        for c, tip in enumerate((
            "Frame number containing this HTTP response",
            "HTTP Host header",
            "Requested filename or URI path",
            "MIME Content-Type header",
            "Payload size in bytes",
            "SHA-256 hash of extracted response body",
        )):
            hi = self._obj_table.horizontalHeaderItem(c)
            if hi is not None:
                hi.setToolTip(tip)
        oh = self._obj_table.horizontalHeader()
        if oh is not None:
            oh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            oh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self._obj_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._obj_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._obj_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._obj_table.setAccessibleName("Extracted HTTP Objects Table")
        self._obj_table.setToolTip("Select an extracted HTTP object to preview it on the right or save it to disk")
        self._obj_table.currentCellChanged.connect(self._on_obj_row_changed)

        obj_split = QSplitter(Qt.Orientation.Horizontal)
        obj_split.addWidget(self._obj_table)

        preview_box = QWidget()
        pb_lay = QVBoxLayout(preview_box)
        pb_lay.setContentsMargins(4, 0, 0, 0)
        self._obj_img_lbl = QLabel()
        self._obj_img_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._obj_img_lbl.setVisible(False)
        pb_lay.addWidget(self._obj_img_lbl)

        self._obj_text_preview = QTextEdit()
        self._obj_text_preview.setObjectName("mono")
        self._obj_text_preview.setReadOnly(True)
        self._obj_text_preview.setPlaceholderText("Select an HTTP object to preview its image thumbnail, JSON, or text body.")
        self._obj_text_preview.setAccessibleName("HTTP Object Preview")
        self._obj_text_preview.setToolTip("Inline preview of the selected extracted HTTP response body")
        pb_lay.addWidget(self._obj_text_preview, 1)
        obj_split.addWidget(preview_box)
        obj_split.setSizes([620, 360])
        op_lay.addWidget(obj_split, 1)

        self._sub_tabs.addTab(obj_page, "Export HTTP Objects")
        self._sub_tabs.setTabToolTip(1, "Extract and save reconstructed HTTP response bodies (HTML, JSON, files)")

        root.addWidget(self._sub_tabs, 1)

    def set_data(self, streams: list[StreamData], http_objects: list[ExtractedHttpObject]) -> None:
        self._streams = streams
        self._http_objects = http_objects
        self._current_stream = None
        self._viewer.clear()
        self._iso_btn.setEnabled(False)
        self._excl_btn.setEnabled(False)
        self._llm_btn.setEnabled(False)
        self._save_btn.setEnabled(False)
        self._save_raw_btn.setEnabled(False)
        self._render_stream_list()
        self._render_objects()
        self._sub_tabs.setTabText(0, f"Follow Streams ({len(streams)})")
        self._sub_tabs.setTabText(1, f"Export HTTP Objects ({len(http_objects)})")

    def focus_stream(self, stream_id: int) -> None:
        self._sub_tabs.setCurrentIndex(0)
        self._search_input.clear()
        for row in range(self._stream_table.rowCount()):
            it = self._stream_table.item(row, 0)
            if it is not None and it.data(Qt.ItemDataRole.UserRole) == stream_id:
                self._stream_table.selectRow(row)
                return

    def _render_stream_list(self) -> None:
        q = self._search_input.text().strip().lower()
        filtered = [
            s for s in self._streams
            if not q or q in f"{s.stream_id} {s.protocol} {s.client_endpoint} {s.server_endpoint} {s.summary} {s.process_name}".lower()
        ]
        self._stream_table.setRowCount(len(filtered))
        for r, s in enumerate(filtered):
            c0 = QTableWidgetItem(f"#{s.stream_id}")
            c0.setData(Qt.ItemDataRole.UserRole, s.stream_id)
            self._stream_table.setItem(r, 0, c0)
            self._stream_table.setItem(r, 1, QTableWidgetItem(s.protocol))
            self._stream_table.setItem(r, 2, QTableWidgetItem(f"{s.client_endpoint} <-> {s.server_endpoint}"))
            self._stream_table.setItem(r, 3, QTableWidgetItem(str(len(s.packet_indices))))
            self._stream_table.setItem(r, 4, QTableWidgetItem(f"{s.total_bytes:,}"))
            self._stream_table.setItem(r, 5, QTableWidgetItem(s.summary))

    def _render_objects(self) -> None:
        self._obj_table.setRowCount(len(self._http_objects))
        for r, obj in enumerate(self._http_objects):
            self._obj_table.setItem(r, 0, QTableWidgetItem(f"#{obj.frame_number}"))
            self._obj_table.setItem(r, 1, QTableWidgetItem(obj.host))
            self._obj_table.setItem(r, 2, QTableWidgetItem(f"{obj.filename} ({obj.uri})"))
            self._obj_table.setItem(r, 3, QTableWidgetItem(obj.content_type))
            self._obj_table.setItem(r, 4, QTableWidgetItem(f"{obj.size:,} B"))
            self._obj_table.setItem(r, 5, QTableWidgetItem(obj.sha256[:20] + "..."))
        self._save_obj_btn.setEnabled(False)
        self._save_all_obj_btn.setEnabled(len(self._http_objects) > 0)

    def _on_stream_row_changed(self, row: int, _col: int, _pr: int, _pc: int) -> None:
        if row < 0:
            self._current_stream = None
            self._iso_btn.setEnabled(False)
            self._excl_btn.setEnabled(False)
            self._llm_btn.setEnabled(False)
            self._save_btn.setEnabled(False)
            self._save_raw_btn.setEnabled(False)
            return
        it = self._stream_table.item(row, 0)
        if it is None:
            return
        sid = it.data(Qt.ItemDataRole.UserRole)
        self._current_stream = next((s for s in self._streams if s.stream_id == sid), None)
        has_s = self._current_stream is not None
        self._iso_btn.setEnabled(has_s)
        self._excl_btn.setEnabled(has_s)
        self._llm_btn.setEnabled(has_s)
        self._save_btn.setEnabled(has_s)
        self._save_raw_btn.setEnabled(has_s)
        self._render_selected_stream()

    def _render_selected_stream(self) -> None:
        s = self._current_stream
        if s is None:
            self._viewer.clear()
            return
        mode = str(self._mode_combo.currentData())
        c_client = self._palette.semantic("info").name()
        c_server = self._palette.semantic("warning").name()
        c_muted = self._palette.chrome("text_muted").name()

        parts = [
            f"<pre style='margin:0;'>",
            f"<span style='color:{c_muted};'><b>Stream #{s.stream_id} ({html.escape(s.protocol)})</b>  |  "
            f"{html.escape(s.client_endpoint)} &lt;-&gt; {html.escape(s.server_endpoint)}<br>"
            f"Packets: {len(s.packet_indices)}  |  Client-&gt;Server: {s.client_bytes:,} B  |  "
            f"Server-&gt;Client: {s.server_bytes:,} B  |  Duration: {s.duration_s:.3f}s</span><br>",
            f"<span style='color:{c_muted};'>{'=' * 78}</span><br>",
        ]
        dir_filter = str(self._dir_combo.currentData())
        for seg in s.segments:
            if dir_filter != "both" and seg.direction != dir_filter:
                continue
            is_cli = seg.direction == "client_to_server"
            color = c_client if is_cli else c_server
            tag = "&gt;&gt;&gt; CLIENT -&gt; SERVER" if is_cli else "&lt;&lt;&lt; SERVER -&gt; CLIENT"
            if not seg.payload:
                body = seg.summary
            elif mode == "pretty":
                body = pretty_format_http_payload(seg.payload)
            elif mode == "hex":
                body = format_hex_dump(seg.payload)
            elif mode == "raw":
                body = seg.payload.hex()
            else:
                body = seg.payload.decode("utf-8", errors="replace")
            parts.append(
                f"<br><span style='color:{color};'><b>[{tag} | Frame #{seg.frame_number} | {len(seg.payload)} bytes]</b><br>"
                f"{html.escape(body)}</span><br>"
            )
        parts.append("</pre>")
        self._viewer.setHtml("".join(parts))

    def _on_filter_stream(self) -> None:
        s = self._current_stream
        if s is None:
            return
        key = "udp.stream" if s.protocol in ("UDP", "DNS", "DHCP", "QUIC") else "tcp.stream"
        self.filter_stream_requested.emit(f"{key} == {s.stream_id}")

    def _on_filter_out_stream(self) -> None:
        s = self._current_stream
        if s is None:
            return
        key = "udp.stream" if s.protocol in ("UDP", "DNS", "DHCP", "QUIC") else "tcp.stream"
        self.filter_stream_requested.emit(f"!({key} == {s.stream_id})")

    def _on_find_in_stream(self) -> None:
        needle = self._find_stream.text().strip()
        if not needle:
            return
        if not self._viewer.find(needle):
            cursor = self._viewer.textCursor()
            cursor.movePosition(cursor.MoveOperation.Start)
            self._viewer.setTextCursor(cursor)
            self._viewer.find(needle)

    def _on_save_stream(self) -> None:
        s = self._current_stream
        if s is None:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Follow Stream", f"stream_{s.stream_id}.txt", "Text Files (*.txt)"
        )
        if path:
            export_stream_text(path, s)

    def _on_save_raw_stream(self) -> None:
        s = self._current_stream
        if s is None:
            return
        dir_filter = str(self._dir_combo.currentData())
        raw = b"".join(
            seg.payload for seg in s.segments
            if dir_filter == "both" or seg.direction == dir_filter
        )
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Raw Stream Payload", f"stream_{s.stream_id}_{dir_filter}.bin", "Binary Files (*.bin);;All Files (*.*)"
        )
        if path:
            with open(path, "wb") as f:
                f.write(raw)

    def _step_stream(self, delta: int) -> None:
        n = self._stream_table.rowCount()
        if n == 0:
            return
        cur = self._stream_table.currentRow()
        nxt = (cur + delta) % n if cur >= 0 else 0
        self._stream_table.selectRow(nxt)

    def _on_copy_stream_llm(self) -> None:
        if self._current_stream is not None:
            self.copy_stream_for_llm_requested.emit(self._current_stream)

    def _on_save_object(self) -> None:
        row = self._obj_table.currentRow()
        if not (0 <= row < len(self._http_objects)):
            return
        obj = self._http_objects[row]
        path, _ = QFileDialog.getSaveFileName(self, "Save Extracted HTTP Object", obj.filename, "All Files (*.*)")
        if path:
            export_http_object(path, obj)

    def _on_obj_row_changed(self, row: int, _col: int, _pr: int, _pc: int) -> None:
        valid = 0 <= row < len(self._http_objects)
        self._save_obj_btn.setEnabled(valid)
        self._obj_img_lbl.setVisible(False)
        self._obj_text_preview.clear()
        if not valid:
            return
        obj = self._http_objects[row]
        ct = obj.content_type.lower()
        if ct.startswith("image/") or obj.filename.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")):
            pm = QPixmap()
            if pm.loadFromData(obj.payload):
                self._obj_img_lbl.setPixmap(pm.scaled(320, 220, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
                self._obj_img_lbl.setVisible(True)
                self._obj_text_preview.setPlainText(f"Image preview: {pm.width()}x{pm.height()} px ({len(obj.payload):,} B)\nContent-Type: {obj.content_type}")
                return
        preview = obj.payload[:8192].decode("utf-8", errors="replace")
        self._obj_text_preview.setPlainText(preview)

    def _on_save_all_objects(self) -> None:
        if not self._http_objects:
            return
        folder = QFileDialog.getExistingDirectory(self, "Choose Folder to Export All HTTP Objects")
        if folder:
            export_all_http_objects(folder, self._http_objects)
