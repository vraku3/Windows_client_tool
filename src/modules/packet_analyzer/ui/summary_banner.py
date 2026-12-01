"""Plain-English Packet Summary Banner with 1-click Stream & Conversation actions."""
from __future__ import annotations

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

from modules.packet_analyzer.dissect.plain_english import explain_packet
from modules.packet_analyzer.store.models import PacketRecord
from modules.packet_analyzer.store.resolvers import NameResolver


class PacketSummaryBanner(QFrame):
    """Explains the currently selected packet in plain English with quick action buttons."""

    follow_stream_requested = pyqtSignal(int)
    filter_conversation_requested = pyqtSignal(str)
    edit_comment_requested = pyqtSignal(int)
    copy_for_llm_requested = pyqtSignal(int)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("paSummaryBanner")
        self._current_pkt: PacketRecord | None = None

        outer = QHBoxLayout(self)
        outer.setContentsMargins(12, 8, 12, 8)
        outer.setSpacing(10)

        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        self._title = QLabel("Select any packet to see a plain-English explanation")
        self._title.setObjectName("paSummaryTitle")
        self._title.setWordWrap(True)
        self._body = QLabel(
            "Tip: Click 'Load Example' in the toolbar to immediately explore DNS, TCP, HTTP, TLS, DHCP/ARP, Gaming UDP, and Windows SMB traces."
        )
        self._body.setObjectName("paSummaryBody")
        self._body.setWordWrap(True)
        text_col.addWidget(self._title)
        text_col.addWidget(self._body)
        outer.addLayout(text_col, 1)

        btn_col = QHBoxLayout()
        btn_col.setSpacing(6)

        self._follow_btn = QPushButton("Follow Stream")
        self._follow_btn.setObjectName("compactBtn")
        self._follow_btn.setEnabled(False)
        self._follow_btn.setToolTip("Open the full reassembled TCP/UDP/HTTP/TLS/DNS conversation for this packet")
        self._follow_btn.clicked.connect(self._on_follow)

        self._conv_btn = QPushButton("Filter Conversation")
        self._conv_btn.setObjectName("compactBtn")
        self._conv_btn.setEnabled(False)
        self._conv_btn.setToolTip("Show only packets exchanged between these two endpoints")
        self._conv_btn.clicked.connect(self._on_filter_conv)

        self._comment_btn = QPushButton("Add Note")
        self._comment_btn.setObjectName("compactBtn")
        self._comment_btn.setEnabled(False)
        self._comment_btn.setToolTip("Attach a comment/note to this packet (saved in PCAPNG export)")
        self._comment_btn.clicked.connect(self._on_comment)

        self._llm_btn = QPushButton("Copy for LLM")
        self._llm_btn.setObjectName("compactBtn")
        self._llm_btn.setEnabled(False)
        self._llm_btn.setToolTip(
            "Copy this entire packet (plain-English summary, all protocol fields & descriptions, findings, and Hex/ASCII dump) to paste into an AI/LLM (Ctrl+Shift+C)"
        )
        self._llm_btn.clicked.connect(self._on_copy_llm)

        btn_col.addWidget(self._follow_btn)
        btn_col.addWidget(self._conv_btn)
        btn_col.addWidget(self._comment_btn)
        btn_col.addWidget(self._llm_btn)
        outer.addLayout(btn_col)

    def set_packet(self, pkt: PacketRecord | None, resolver: NameResolver | None = None) -> None:
        self._current_pkt = pkt
        if pkt is None:
            self._title.setText("Select any packet to see a plain-English explanation")
            self._body.setText(
                "Click a packet in the list below to inspect its decoded protocol layers, raw Hex/ASCII bytes, and plain-English explanation."
            )
            self._follow_btn.setEnabled(False)
            self._conv_btn.setEnabled(False)
            self._comment_btn.setEnabled(False)
            self._llm_btn.setEnabled(False)
            return

        headline, detail = explain_packet(pkt, resolver=resolver)
        if pkt.comment:
            detail += f"  |  Your Note: {pkt.comment}"
        self._title.setText(f"Frame #{pkt.frame_number}: {headline}")
        self._body.setText(detail)
        self._follow_btn.setEnabled(pkt.stream_id >= 0)
        self._conv_btn.setEnabled(bool(pkt.src and pkt.dst))
        self._comment_btn.setEnabled(True)
        self._llm_btn.setEnabled(True)
        self._comment_btn.setText("Edit Note" if pkt.comment else "Add Note")

    def _on_follow(self) -> None:
        if self._current_pkt is not None and self._current_pkt.stream_id >= 0:
            self.follow_stream_requested.emit(self._current_pkt.stream_id)

    def _on_filter_conv(self) -> None:
        pkt = self._current_pkt
        if pkt is None:
            return
        if pkt.stream_id >= 0 and pkt.protocol.upper() not in ("ARP", "ICMP", "ICMPV6"):
            key = "tcp.stream" if pkt.src_port >= 0 and "tcp" in pkt.protocols_stack else "udp.stream"
            self.filter_conversation_requested.emit(f"{key} == {pkt.stream_id}")
        elif pkt.src and pkt.dst:
            self.filter_conversation_requested.emit(f"ip.addr == {pkt.src} && ip.addr == {pkt.dst}")

    def _on_comment(self) -> None:
        if self._current_pkt is not None:
            self.edit_comment_requested.emit(self._current_pkt.index)

    def _on_copy_llm(self) -> None:
        if self._current_pkt is not None:
            self.copy_for_llm_requested.emit(self._current_pkt.index)
