"""Virtualized Packet List QTableView + Context Menu + Integrated Find Bar (Ctrl+F)."""
from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from modules.packet_analyzer.export.exporters import (
    format_bytes_as_base64,
    format_bytes_as_c_array,
    format_bytes_as_python,
    format_packet_as_repro_command,
)
from modules.packet_analyzer.store.packet_store import PacketStore
from modules.packet_analyzer.ui.packet_model import PacketTableModel


class PacketListContainer(QWidget):
    """Wraps the virtualized Packet TableView, Quick Navigation strip, and Find Bar."""

    packet_selected = pyqtSignal(int)  # store_idx (-1 if none)
    follow_stream_requested = pyqtSignal(int)
    apply_filter_requested = pyqtSignal(str)
    append_filter_requested = pyqtSignal(str, str)  # combinator, expr
    toggle_mark_requested = pyqtSignal(int)
    toggle_ignore_requested = pyqtSignal(int)
    toggle_time_ref_requested = pyqtSignal(int)
    edit_comment_requested = pyqtSignal(int)
    copy_for_llm_requested = pyqtSignal(int)
    copy_diff_llm_requested = pyqtSignal(int, int)  # idx_a, idx_b
    detach_packet_requested = pyqtSignal(int)  # store_idx
    jump_error_requested = pyqtSignal(int)  # +1 or -1
    go_to_packet_requested = pyqtSignal()
    copy_filtered_llm_requested = pyqtSignal()
    show_notes_requested = pyqtSignal()
    show_properties_requested = pyqtSignal()
    show_shortcuts_requested = pyqtSignal()

    def __init__(self, store: PacketStore, model: PacketTableModel, parent=None) -> None:
        super().__init__(parent)
        self._store = store
        self._model = model
        self._diff_baseline: int = -1
        self._base_font_pt: int = 0
        self._font_delta: int = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        # Quick Navigation Strip (1-click First/Last/Prev Error/Next Error/Go To/Find)
        nav = QHBoxLayout()
        nav.setContentsMargins(0, 0, 0, 0)
        nav.setSpacing(4)
        for text, tip, cb in (
            ("⏮ First", "Jump to the first visible packet", self._jump_first),
            ("⏭ Last", "Jump to the last visible packet", self._jump_last),
            ("◀ Prev Error", "Jump to previous error or warning packet (Shift+F8)", lambda: self.jump_error_requested.emit(-1)),
            ("Next Error ▶", "Jump to next error or warning packet (F8)", lambda: self.jump_error_requested.emit(1)),
            ("Go To #", "Jump to a specific frame number (Ctrl+G)", self.go_to_packet_requested.emit),
            ("🔍 Find", "Search packets by text or hex bytes (Ctrl+F)", self.show_find_bar),
            ("Filtered → LLM", "Copy the top 30 currently displayed packets as a Markdown table for an LLM", self.copy_filtered_llm_requested.emit),
            ("Notes ★", "Open Packet Notes & Bookmarks Drawer listing all marked and commented frames", self.show_notes_requested.emit),
            ("Properties", "Show Capture File Properties (duration, avg Mbps, link type, totals)", self.show_properties_requested.emit),
            ("Shortcuts (F1)", "Show all Packet Analyzer keyboard shortcuts", self.show_shortcuts_requested.emit),
        ):
            b = QPushButton(text)
            b.setObjectName("compactBtn")
            b.setToolTip(tip)
            b.clicked.connect(cb)
            nav.addWidget(b)
        self._autoscroll_chk = QCheckBox("Auto-Scroll")
        self._autoscroll_chk.setChecked(True)
        self._autoscroll_chk.setToolTip("Automatically scroll to newest packets during live capture (uncheck to freeze view)")
        nav.addWidget(self._autoscroll_chk)

        self._relaxed_chk = QCheckBox("Relaxed Rows")
        self._relaxed_chk.setChecked(False)
        self._relaxed_chk.setToolTip("Switch between compact (22px) and comfortable (28px) row height")
        self._relaxed_chk.toggled.connect(self._on_density_toggled)
        nav.addWidget(self._relaxed_chk)
        nav.addStretch(1)
        layout.addLayout(nav)

        # Hidden-by-default Find Packet bar (Ctrl+F)
        self._find_bar = QWidget(self)
        fb_layout = QHBoxLayout(self._find_bar)
        fb_layout.setContentsMargins(4, 2, 4, 2)
        fb_layout.setSpacing(6)

        fb_layout.addWidget(QLabel("Find Packet:"))
        self._find_mode = QComboBox()
        self._find_mode.addItem("Text (Info / Host / ASCII)", "text")
        self._find_mode.addItem("Hex Bytes (e.g. 47 45 54)", "hex")
        self._find_mode.setToolTip("Choose whether to search decoded text/ASCII or raw hexadecimal bytes")
        self._find_mode.setAccessibleName("Find Packet Mode")
        fb_layout.addWidget(self._find_mode)

        self._find_input = QLineEdit()
        self._find_input.setPlaceholderText("Search in packets (Ctrl+F)...")
        self._find_input.setToolTip("Type text or hex bytes to jump to the next matching packet")
        self._find_input.setAccessibleName("Find Packet Input")
        self._find_input.returnPressed.connect(lambda: self._find_step(1))
        fb_layout.addWidget(self._find_input, 1)

        btn_prev = QPushButton("Prev")
        btn_prev.setObjectName("compactBtn")
        btn_prev.setToolTip("Jump to previous matching packet")
        btn_prev.clicked.connect(lambda: self._find_step(-1))
        fb_layout.addWidget(btn_prev)

        btn_next = QPushButton("Next")
        btn_next.setObjectName("compactBtn")
        btn_next.setToolTip("Jump to next matching packet")
        btn_next.clicked.connect(lambda: self._find_step(1))
        fb_layout.addWidget(btn_next)

        self._find_status = QLabel("")
        self._find_status.setObjectName("secSectionMeta")
        fb_layout.addWidget(self._find_status)

        btn_close = QPushButton("✕")
        btn_close.setObjectName("compactBtn")
        btn_close.setToolTip("Close the Find Packet bar")
        btn_close.clicked.connect(self._find_bar.hide)
        fb_layout.addWidget(btn_close)

        self._find_bar.setVisible(False)
        layout.addWidget(self._find_bar)

        # Virtualized QTableView
        self.table = QTableView(self)
        self.table.setModel(model)
        self.table.setCornerButtonEnabled(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setSortingEnabled(True)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)
        self.table.doubleClicked.connect(self._on_row_double_clicked)
        self.table.setAccessibleName("Captured Packets Table")
        self.table.setAccessibleDescription(
            "Virtualized list of captured or loaded network packets with protocol color coding."
        )
        self.table.setToolTip(
            "Click any packet to inspect its layers and bytes; right-click for Follow Stream, Filter, Mark, or Comment."
        )

        vh = self.table.verticalHeader()
        if vh is not None:
            vh.setVisible(False)
            vh.setDefaultSectionSize(22)
            vh.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)

        hh = self.table.horizontalHeader()
        if hh is not None:
            hh.setStretchLastSection(True)
            hh.setHighlightSections(False)
            hh.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            hh.customContextMenuRequested.connect(self._on_header_context_menu)
        self.table.setColumnWidth(0, 62)   # No.
        self.table.setColumnWidth(1, 95)   # Time
        self.table.setColumnWidth(2, 175)  # Source
        self.table.setColumnWidth(3, 175)  # Destination
        self.table.setColumnWidth(4, 72)   # Protocol
        self.table.setColumnWidth(5, 64)   # Length
        self.table.setColumnWidth(6, 130)  # Process

        sel = self.table.selectionModel()
        if sel is not None:
            sel.currentRowChanged.connect(self._on_row_changed)

        layout.addWidget(self.table, 1)

    def show_find_bar(self) -> None:
        self._find_bar.setVisible(True)
        self._find_input.setFocus()
        self._find_input.selectAll()

    def auto_scroll_enabled(self) -> bool:
        return self._autoscroll_chk.isChecked()

    def adjust_font_size(self, delta: int) -> None:
        font = self.table.font()
        if self._base_font_pt <= 0:
            self._base_font_pt = max(8, font.pointSize() if font.pointSize() > 0 else 9)
        self._font_delta = max(-3, min(8, self._font_delta + delta))
        new_pt = max(7, min(18, self._base_font_pt + self._font_delta))
        font.setPointSize(new_pt)
        self.table.setFont(font)
        vh = self.table.verticalHeader()
        if vh is not None:
            vh.setDefaultSectionSize(max(18, new_pt + 13))

    def reset_font_size(self) -> None:
        if self._base_font_pt > 0:
            self._font_delta = 0
            font = self.table.font()
            font.setPointSize(self._base_font_pt)
            self.table.setFont(font)
            vh = self.table.verticalHeader()
            if vh is not None:
                vh.setDefaultSectionSize(28 if self._relaxed_chk.isChecked() else 22)

    def _on_density_toggled(self, relaxed: bool) -> None:
        vh = self.table.verticalHeader()
        if vh is not None:
            vh.setDefaultSectionSize(28 if relaxed else 22)

    def _on_header_context_menu(self, pos) -> None:
        hh = self.table.horizontalHeader()
        if hh is None:
            return
        menu = QMenu(self)
        for col in range(1, self._model.columnCount()):
            title = str(self._model.headerData(col, Qt.Orientation.Horizontal, Qt.ItemDataRole.DisplayRole) or f"Col {col}")
            act = menu.addAction(title)
            act.setCheckable(True)
            act.setChecked(not self.table.isColumnHidden(col))
            act.setToolTip(f"Show or hide the '{title}' column")
            act.toggled.connect(lambda checked, c=col: self.table.setColumnHidden(c, not checked))
        menu.exec(hh.mapToGlobal(pos))

    def _jump_first(self) -> None:
        if self._model.rowCount() > 0:
            self.table.selectRow(0)
            self.table.scrollToTop()

    def _jump_last(self) -> None:
        n = self._model.rowCount()
        if n > 0:
            self.table.selectRow(n - 1)
            self.table.scrollToBottom()

    def hide_find_bar(self) -> None:
        self._find_bar.setVisible(False)

    def current_store_index(self) -> int:
        idx = self.table.currentIndex()
        if not idx.isValid():
            return -1
        return self._model.store_index_for_row(idx.row())

    def select_store_index(self, store_idx: int) -> None:
        row = self._model.row_for_store_index(store_idx)
        if row >= 0:
            self.table.selectRow(row)
            self.table.scrollTo(self._model.index(row, 0), QAbstractItemView.ScrollHint.PositionAtCenter)

    def _on_row_changed(self, current, _prev) -> None:
        if current.isValid():
            s_idx = self._model.store_index_for_row(current.row())
            self.packet_selected.emit(s_idx)
        else:
            self.packet_selected.emit(-1)

    def _on_row_double_clicked(self, index) -> None:
        if index.isValid():
            s_idx = self._model.store_index_for_row(index.row())
            if s_idx >= 0:
                self.detach_packet_requested.emit(s_idx)

    def _find_step(self, direction: int) -> None:
        query = self._find_input.text().strip()
        row_count = self._model.rowCount()
        if not query or row_count == 0:
            self._find_status.setText("")
            return

        mode = str(self._find_mode.currentData())
        needle_bytes = b""
        if mode == "hex":
            try:
                needle_bytes = bytes.fromhex(query.replace(" ", "").replace(":", ""))
            except ValueError:
                self._find_status.setText("Invalid hex bytes")
                return
        q_low = query.lower()

        cur_row = self.table.currentIndex().row() if self.table.currentIndex().isValid() else -1
        for step in range(1, row_count + 1):
            r = (cur_row + direction * step) % row_count
            s_idx = self._model.store_index_for_row(r)
            if s_idx < 0:
                continue
            matched = False
            if mode == "hex":
                matched = needle_bytes in self._store.raw_frames[s_idx]
            else:
                hay = (
                    f"{self._store.srcs[s_idx]} {self._store.dsts[s_idx]} "
                    f"{self._store.protocols[s_idx]} {self._store.process_names[s_idx]} "
                    f"{self._store.infos[s_idx]} {self._store.comments.get(s_idx, '')}"
                ).lower()
                matched = (q_low in hay) or (query.encode("latin-1", errors="ignore") in self._store.raw_frames[s_idx])
            if matched:
                self.table.selectRow(r)
                self.table.scrollTo(self._model.index(r, 0), QAbstractItemView.ScrollHint.PositionAtCenter)
                self._find_status.setText(f"Matched Frame #{s_idx + 1}")
                return
        self._find_status.setText("No match found")

    def _on_context_menu(self, pos) -> None:
        index = self.table.indexAt(pos)
        if not index.isValid():
            return
        s_idx = self._model.store_index_for_row(index.row())
        if s_idx < 0:
            return

        src = self._store.srcs[s_idx]
        dst = self._store.dsts[s_idx]
        proto = self._store.protocols[s_idx].lower()
        sid = self._store.stream_ids[s_idx]
        proc = self._store.process_names[s_idx]

        menu = QMenu(self)
        act_follow = None
        if sid >= 0:
            act_follow = menu.addAction(f"Follow Stream #{sid}")
            act_follow.setToolTip("Open the reassembled conversation for this stream")
            menu.addSeparator()

        act_src = menu.addAction(f"Filter Source: ip.src == {src}")
        act_src.setToolTip("Show only packets sent from this source address")
        act_dst = menu.addAction(f"Filter Destination: ip.dst == {dst}")
        act_dst.setToolTip("Show only packets sent to this destination address")
        act_proto = menu.addAction(f"Filter Protocol: {proto}")
        act_proto.setToolTip("Show only packets of this protocol")
        act_proc = None
        if proc:
            act_proc = menu.addAction(f'Filter Process: proc == "{proc}"')
            act_proc.setToolTip("Show only packets belonging to this Windows executable")

        hide_menu = menu.addMenu("Hide Noise (Exclude)...")
        act_hide_src = hide_menu.addAction(f"Hide Source: !(ip.src == {src})")
        act_hide_src.setToolTip("Append exclusion to hide packets from this source")
        act_hide_dst = hide_menu.addAction(f"Hide Destination: !(ip.dst == {dst})")
        act_hide_dst.setToolTip("Append exclusion to hide packets to this destination")
        act_hide_proto = hide_menu.addAction(f"Hide Protocol: !({proto})")
        act_hide_proto.setToolTip("Append exclusion to hide all packets of this protocol")

        menu.addSeparator()
        act_detach = menu.addAction(f"Pop Out Frame #{s_idx + 1} in Floating Window")
        act_detach.setToolTip("Open this packet in a separate floating window while you browse other packets")
        act_set_base = menu.addAction(f"Set Frame #{s_idx + 1} as Diff Baseline")
        act_set_base.setToolTip("Remember this packet so you can compare another packet against it for an LLM")
        act_diff_llm = None
        if 0 <= self._diff_baseline < len(self._store) and self._diff_baseline != s_idx:
            act_diff_llm = menu.addAction(
                f"Copy Diff (Frame #{self._diff_baseline + 1} vs #{s_idx + 1}) for LLM"
            )
            act_diff_llm.setToolTip("Copy a field-by-field comparison between the baseline packet and this packet for an LLM")

        menu.addSeparator()
        is_marked = s_idx in self._store.marked
        act_mark = menu.addAction("Unmark Packet (Ctrl+M)" if is_marked else "Mark / Bookmark Packet (Ctrl+M)")
        act_mark.setToolTip("Toggle bookmark star on this packet")
        is_ign = s_idx in self._store.ignored
        act_ign = menu.addAction("Unignore Packet (Ctrl+D)" if is_ign else "Ignore Packet (Ctrl+D)")
        act_ign.setToolTip("Strike through this packet and exclude it from capture exports")
        is_ref = self._store.time_ref_idx == s_idx
        act_ref = menu.addAction("Clear Time Reference (Ctrl+T)" if is_ref else "Set Time Reference *REF* (Ctrl+T)")
        act_ref.setToolTip("Measure all other packet timestamps relative to this packet")
        act_comment = menu.addAction("Edit Packet Comment / Note...")
        act_comment.setToolTip("Add or edit a note saved with this packet in PCAPNG exports")
        act_copy = menu.addAction("Copy Summary Line")
        act_copy.setToolTip("Copy this packet's one-line summary text to the clipboard")
        act_copy_llm = menu.addAction("Copy Full Packet for LLM / AI (Ctrl+Shift+C)")
        act_copy_llm.setToolTip(
            "Copy the full packet (summary, plain-English explanation, all protocol fields, findings, and Hex/ASCII dump) formatted for an LLM"
        )
        repro_cmd = format_packet_as_repro_command(self._store, s_idx)
        act_repro = None
        if repro_cmd:
            act_repro = menu.addAction(f"Copy Repro Command ({repro_cmd.split()[0]})")
            act_repro.setToolTip(f"Copy runnable diagnostic command: {repro_cmd}")
        bytes_menu = menu.addMenu("Copy Raw Bytes As...")
        act_hex = bytes_menu.addAction("Hex String")
        act_hex.setToolTip("Copy raw packet bytes as a space-separated hex string")
        act_py = bytes_menu.addAction("Python bytes (b\"...\")")
        act_py.setToolTip("Copy raw packet bytes as a Python bytes literal")
        act_c = bytes_menu.addAction("C Byte Array")
        act_c.setToolTip("Copy raw packet bytes as a C unsigned char array")
        act_b64 = bytes_menu.addAction("Base64")
        act_b64.setToolTip("Copy raw packet bytes encoded as Base64")

        chosen = menu.exec(self.table.viewport().mapToGlobal(pos))
        if chosen is None:
            return
        raw = self._store.raw_frames[s_idx]
        if chosen == act_follow and sid >= 0:
            self.follow_stream_requested.emit(sid)
        elif chosen == act_src:
            self.apply_filter_requested.emit(f"ip.src == {src}")
        elif chosen == act_dst:
            self.apply_filter_requested.emit(f"ip.dst == {dst}")
        elif chosen == act_proto:
            self.apply_filter_requested.emit(proto)
        elif chosen == act_proc and proc:
            self.apply_filter_requested.emit(f'proc == "{proc}"')
        elif chosen == act_hide_src:
            self.append_filter_requested.emit("&&", f"!(ip.src == {src})")
        elif chosen == act_hide_dst:
            self.append_filter_requested.emit("&&", f"!(ip.dst == {dst})")
        elif chosen == act_hide_proto:
            self.append_filter_requested.emit("&&", f"!({proto})")
        elif chosen == act_detach:
            self.detach_packet_requested.emit(s_idx)
        elif chosen == act_set_base:
            self._diff_baseline = s_idx
        elif act_diff_llm is not None and chosen == act_diff_llm:
            self.copy_diff_llm_requested.emit(self._diff_baseline, s_idx)
        elif chosen == act_mark:
            self.toggle_mark_requested.emit(s_idx)
        elif chosen == act_ign:
            self.toggle_ignore_requested.emit(s_idx)
        elif chosen == act_ref:
            self.toggle_time_ref_requested.emit(s_idx)
        elif chosen == act_comment:
            self.edit_comment_requested.emit(s_idx)
        elif chosen == act_copy_llm:
            self.copy_for_llm_requested.emit(s_idx)
        elif act_repro is not None and chosen == act_repro and repro_cmd:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(repro_cmd)
        elif chosen == act_hex:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(" ".join(f"{b:02x}" for b in raw))
        elif chosen == act_py:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(format_bytes_as_python(raw))
        elif chosen == act_c:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(format_bytes_as_c_array(raw))
        elif chosen == act_b64:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(format_bytes_as_base64(raw))
        elif chosen == act_copy:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(
                    f"#{s_idx + 1} {src} -> {dst} [{self._store.protocols[s_idx]}] {self._store.infos[s_idx]}"
                )
