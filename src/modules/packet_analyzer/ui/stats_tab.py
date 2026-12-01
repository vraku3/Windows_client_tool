"""Statistics Tab: Theme-aware QPainter IO Graph, Protocol Hierarchy, Conversations, Endpoints, SRT, Flow."""
from __future__ import annotations

from PyQt6.QtCore import QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QMouseEvent, QPainter, QPaintEvent, QPen
from PyQt6.QtWidgets import (
    QHeaderView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from modules.packet_analyzer.analysis.stats import (
    ConversationRow,
    EndpointRow,
    FlowStep,
    IoBucket,
    PacketSizeBucket,
    ProcessStatRow,
    ProtocolStatRow,
    ServiceResponseRow,
)
from modules.packet_analyzer.ui.palette import PacketPalette


class IoGraphWidget(QWidget):
    """Custom QPainter time-series IO Graph (Packets, Errors, Retransmissions)."""

    bucket_clicked = pyqtSignal(float)  # relative time_offset_s

    def __init__(self, palette: PacketPalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette
        self._buckets: list[IoBucket] = []
        self._plot_rect = QRectF()
        self.setMinimumHeight(200)
        self.setAccessibleName("Traffic IO Graph")
        self.setAccessibleDescription(
            "Time-series bar chart showing packets, errors, and retransmissions across the capture duration."
        )
        self.setToolTip(
            "Traffic volume (blue), Errors (red), and Retransmissions (amber) over capture time. Click any bar to jump to that moment."
        )

    def set_buckets(self, buckets: list[IoBucket]) -> None:
        self._buckets = buckets
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = self.rect()

        bg = self._palette.chrome("surface")
        outline = self._palette.chrome("outline")
        text_c = self._palette.chrome("text")
        muted = self._palette.chrome("text_muted")
        c_pkts = self._palette.chart(0)
        c_err = self._palette.semantic("error")
        c_warn = self._palette.semantic("warning")

        p.fillRect(rect, bg)
        p.setPen(QPen(outline, 1))
        p.drawRect(rect.adjusted(0, 0, -1, -1))

        if not self._buckets:
            p.setPen(muted)
            p.drawText(rect, Qt.AlignmentFlag.AlignCenter, "Load or capture packets to view the Traffic IO Graph.")
            return

        pad_l, pad_r, pad_t, pad_b = 52, 18, 28, 30
        plot = rect.adjusted(pad_l, pad_t, -pad_r, -pad_b)
        self._plot_rect = QRectF(plot)
        if plot.width() < 20 or plot.height() < 20:
            return

        max_p = max((b.packets for b in self._buckets), default=1) or 1

        # Legend
        p.setPen(text_c)
        p.drawText(pad_l, 18, f"IO Graph (Peak: {max_p} packets/bucket)   ■ Packets   ■ Errors   ■ Retransmissions")

        # Horizontal grid lines
        p.setPen(QPen(outline, 1, Qt.PenStyle.DotLine))
        for step in range(4):
            y = plot.bottom() - (plot.height() * step / 3.0)
            p.drawLine(int(plot.left()), int(y), int(plot.right()), int(y))
            p.setPen(muted)
            p.drawText(6, int(y) + 4, str(int(max_p * step / 3.0)))
            p.setPen(QPen(outline, 1, Qt.PenStyle.DotLine))

        n = len(self._buckets)
        bar_w = max(4.0, (plot.width() / n) - 3.0)
        for i, b in enumerate(self._buckets):
            x = plot.left() + (i * plot.width() / n) + 1.5
            h = (b.packets / max_p) * plot.height()
            p.fillRect(QRectF(x, plot.bottom() - h, bar_w, h), c_pkts)
            if b.retransmissions > 0:
                rh = (b.retransmissions / max_p) * plot.height()
                p.fillRect(QRectF(x, plot.bottom() - rh, bar_w, max(3.0, rh)), c_warn)
            if b.errors > 0:
                eh = (b.errors / max_p) * plot.height()
                p.fillRect(QRectF(x, plot.bottom() - eh, bar_w, max(3.0, eh)), c_err)

        # X-axis start/end labels
        p.setPen(muted)
        p.drawText(plot.left(), rect.bottom() - 8, f"{self._buckets[0].time_offset_s:.2f}s")
        end_lbl = f"{self._buckets[-1].time_offset_s:.2f}s"
        p.drawText(plot.right() - 48, rect.bottom() - 8, end_lbl)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if self._buckets and self._plot_rect.width() > 0:
            x = event.position().x()
            if self._plot_rect.left() <= x <= self._plot_rect.right():
                frac = (x - self._plot_rect.left()) / self._plot_rect.width()
                idx = min(len(self._buckets) - 1, max(0, int(frac * len(self._buckets))))
                self.bucket_clicked.emit(self._buckets[idx].time_offset_s)
        super().mousePressEvent(event)


def _make_table(headers: list[tuple[str, str]], acc_name: str, tip: str) -> QTableWidget:
    tbl = QTableWidget(0, len(headers))
    tbl.setCornerButtonEnabled(False)
    tbl.setHorizontalHeaderLabels([h[0] for h in headers])
    for idx, (_title, htip) in enumerate(headers):
        hi = tbl.horizontalHeaderItem(idx)
        if hi is not None:
            hi.setToolTip(htip)
    hh = tbl.horizontalHeader()
    if hh is not None:
        hh.setStretchLastSection(True)
    tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    tbl.setAlternatingRowColors(True)
    tbl.setAccessibleName(acc_name)
    tbl.setToolTip(tip)
    return tbl


class StatisticsTab(QWidget):
    """Wireshark-style Statistics suite: IO Graph, Protocol Hierarchy, Conversations, Endpoints, By Process, SRT, Flow."""

    jump_to_time_requested = pyqtSignal(float)
    apply_filter_requested = pyqtSignal(str)
    jump_to_frame_requested = pyqtSignal(int)

    def __init__(self, palette: PacketPalette, parent=None) -> None:
        super().__init__(parent)
        self._conv_rows: list[ConversationRow] = []
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(6)

        self._io_graph = IoGraphWidget(palette, self)
        self._io_graph.bucket_clicked.connect(self.jump_to_time_requested.emit)
        root.addWidget(self._io_graph)

        self._tabs = QTabWidget()
        self._tabs.setAccessibleName("Statistics Sub-Tabs")

        self._proto_tbl = _make_table(
            [
                ("Protocol", "Protocol name"),
                ("Packets", "Number of packets"),
                ("% Packets", "Share of total packet count"),
                ("Bytes", "Total bytes on the wire"),
                ("% Bytes", "Share of total wire bytes"),
            ],
            "Protocol Hierarchy Table",
            "Breakdown of traffic volume by protocol",
        )
        self._conv_tbl = _make_table(
            [
                ("Protocol", "Conversation protocol"),
                ("Endpoint A", "First endpoint IP:port"),
                ("Endpoint B", "Second endpoint IP:port"),
                ("Packets", "Total packets exchanged"),
                ("Total Bytes", "Combined bytes"),
                ("A -> B", "Bytes sent from A to B"),
                ("B -> A", "Bytes sent from B to A"),
                ("Duration", "Conversation duration in seconds"),
                ("Process", "Owning Windows executable if known"),
            ],
            "Conversations Table",
            "Pairwise endpoint conversations ranked by traffic volume",
        )
        self._ep_tbl = _make_table(
            [
                ("Address", "IPv4, IPv6, or MAC address"),
                ("Resolved Name / Vendor", "Passively learned hostname or MAC hardware vendor"),
                ("Packets", "Total packets sent + received"),
                ("Total Bytes", "Total bytes sent + received"),
                ("Tx Packets", "Packets sent by this endpoint"),
                ("Rx Packets", "Packets received by this endpoint"),
            ],
            "Endpoints Table",
            "All unique hosts and devices seen in this capture",
        )
        self._srt_tbl = _make_table(
            [
                ("Service", "Protocol / service measured (DNS, HTTP, SMB2)"),
                ("Samples", "Number of matched request-response pairs"),
                ("Min (ms)", "Fastest response time in milliseconds"),
                ("Avg (ms)", "Average response time in milliseconds"),
                ("P95 (ms)", "95th percentile response time in milliseconds"),
                ("Max (ms)", "Slowest response time in milliseconds"),
            ],
            "Service Response Time Table",
            "Latency percentiles for DNS, HTTP, and SMB2 request-response pairs",
        )
        self._flow_tbl = _make_table(
            [
                ("Frame", "Frame number"),
                ("Time (s)", "Seconds from start of capture"),
                ("Source", "Sender address"),
                ("Direction", "Flow arrow"),
                ("Destination", "Receiver address"),
                ("Protocol", "Protocol"),
                ("Summary", "Packet summary"),
            ],
            "Flow Sequence Table",
            "Chronological sequence of packet exchanges between hosts",
        )

        self._proc_tbl = _make_table(
            [
                ("Process", "Windows executable owning the network sockets (double-click to filter)"),
                ("PIDs", "Process ID(s) seen for this executable"),
                ("Packets", "Total packets attributed to this process"),
                ("Total Bytes", "Combined wire bytes transferred"),
                ("% Bytes", "Share of total capture bandwidth"),
                ("Streams", "Number of distinct TCP/UDP conversations"),
                ("Errors", "Number of error packets belonging to this process"),
            ],
            "By Process Statistics Table",
            "Windows processes ranked by network bandwidth (double-click any row to filter Packets by that process)",
        )

        self._size_tbl = _make_table(
            [
                ("Size Range", "Wire packet length bucket"),
                ("Packets", "Number of packets in this size range"),
                ("% Packets", "Share of total packets"),
                ("Min (B)", "Smallest packet in this bucket"),
                ("Avg (B)", "Average packet size in this bucket"),
                ("Max (B)", "Largest packet in this bucket"),
            ],
            "Packet Size Distribution Table",
            "Wireshark-style Packet Lengths distribution (spot small ACK floods vs full-MTU bulk transfers)",
        )

        # Wire double-click -> instant filter / jump in Packets tab
        self._proto_tbl.cellDoubleClicked.connect(self._on_proto_dblclick)
        self._conv_tbl.cellDoubleClicked.connect(self._on_conv_dblclick)
        self._ep_tbl.cellDoubleClicked.connect(self._on_ep_dblclick)
        self._proc_tbl.cellDoubleClicked.connect(self._on_proc_dblclick)
        self._flow_tbl.cellDoubleClicked.connect(self._on_flow_dblclick)

        for widget, label, tip in (
            (self._proto_tbl, "Protocol Hierarchy", "Percentage of packets and bytes per protocol (double-click to filter)"),
            (self._conv_tbl, "Conversations", "Endpoint-to-endpoint traffic breakdown (double-click to filter stream)"),
            (self._ep_tbl, "Endpoints", "Unique IP/MAC hosts with resolved hostnames and OUI vendors (double-click to filter)"),
            (self._proc_tbl, "By Process", "Windows apps ranked by network usage and errors (double-click to filter)"),
            (self._size_tbl, "Packet Lengths", "Packet size distribution across standard MTU buckets"),
            (self._srt_tbl, "Service Response Time", "DNS, HTTP, and SMB2 min/avg/p95/max latency in ms"),
            (self._flow_tbl, "Flow Sequence", "Step-by-step packet sequence diagram (double-click to jump to frame)"),
        ):
            idx = self._tabs.addTab(widget, label)
            self._tabs.setTabToolTip(idx, tip)

        root.addWidget(self._tabs, 1)

    def refresh_theme(self) -> None:
        self._io_graph.update()

    def _on_proto_dblclick(self, row: int, _col: int) -> None:
        it = self._proto_tbl.item(row, 0)
        if it is not None and it.text().strip():
            self.apply_filter_requested.emit(it.text().strip().lower())

    def _on_conv_dblclick(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._conv_rows):
            cv = self._conv_rows[row]
            if cv.stream_id >= 0:
                key = "udp.stream" if cv.protocol.upper() in ("UDP", "DNS", "DHCP", "QUIC", "MDNS", "SSDP") else "tcp.stream"
                self.apply_filter_requested.emit(f"{key} == {cv.stream_id}")
            else:
                self.apply_filter_requested.emit(f"host == {cv.addr_a} && host == {cv.addr_b}")

    def _on_ep_dblclick(self, row: int, _col: int) -> None:
        it = self._ep_tbl.item(row, 0)
        if it is not None and it.text().strip():
            self.apply_filter_requested.emit(f"host == {it.text().strip()}")

    def _on_proc_dblclick(self, row: int, _col: int) -> None:
        it = self._proc_tbl.item(row, 0)
        if it is not None:
            name = it.text().strip()
            if name and not name.startswith("("):
                self.apply_filter_requested.emit(f'proc == "{name}"')

    def _on_flow_dblclick(self, row: int, _col: int) -> None:
        it = self._flow_tbl.item(row, 0)
        if it is not None:
            txt = it.text().lstrip("#").strip()
            if txt.isdigit():
                self.jump_to_frame_requested.emit(int(txt))

    def set_stats(
        self,
        buckets: list[IoBucket],
        protocols: list[ProtocolStatRow],
        conversations: list[ConversationRow],
        endpoints: list[EndpointRow],
        srt: list[ServiceResponseRow],
        flow: list[FlowStep],
        processes: list[ProcessStatRow] | None = None,
        sizes: list[PacketSizeBucket] | None = None,
    ) -> None:
        self._conv_rows = conversations
        self._io_graph.set_buckets(buckets)

        self._proto_tbl.setRowCount(len(protocols))
        for r, p in enumerate(protocols):
            vals = (p.protocol, str(p.packets), f"{p.pct_packets:.1f}%", f"{p.bytes:,}", f"{p.pct_bytes:.1f}%")
            for c, v in enumerate(vals):
                self._proto_tbl.setItem(r, c, QTableWidgetItem(v))

        self._conv_tbl.setRowCount(len(conversations))
        for r, cv in enumerate(conversations):
            ep_a = f"{cv.addr_a}:{cv.port_a}" if cv.port_a >= 0 else cv.addr_a
            ep_b = f"{cv.addr_b}:{cv.port_b}" if cv.port_b >= 0 else cv.addr_b
            vals = (
                cv.protocol, ep_a, ep_b, str(cv.packets), f"{cv.bytes:,}",
                f"{cv.a_to_b_bytes:,}", f"{cv.b_to_a_bytes:,}", f"{cv.duration_s:.3f}s", cv.process_name,
            )
            for c, v in enumerate(vals):
                self._conv_tbl.setItem(r, c, QTableWidgetItem(v))

        self._ep_tbl.setRowCount(len(endpoints))
        for r, ep in enumerate(endpoints):
            vals = (ep.address, ep.resolved_name, str(ep.packets), f"{ep.bytes:,}", str(ep.tx_packets), str(ep.rx_packets))
            for c, v in enumerate(vals):
                self._ep_tbl.setItem(r, c, QTableWidgetItem(v))

        self._srt_tbl.setRowCount(len(srt))
        for r, s in enumerate(srt):
            vals = (s.service, str(s.count), f"{s.min_ms:.1f}", f"{s.avg_ms:.1f}", f"{s.p95_ms:.1f}", f"{s.max_ms:.1f}")
            for c, v in enumerate(vals):
                self._srt_tbl.setItem(r, c, QTableWidgetItem(v))

        self._flow_tbl.setRowCount(len(flow))
        for r, st in enumerate(flow):
            vals = (f"#{st.frame_number}", f"{st.rel_time_s:.4f}", st.src, "───▶", st.dst, st.protocol, st.comment)
            for c, v in enumerate(vals):
                self._flow_tbl.setItem(r, c, QTableWidgetItem(v))

        proc_list = processes or []
        self._proc_tbl.setRowCount(len(proc_list))
        for r, pr in enumerate(proc_list):
            vals = (
                pr.process_name, pr.pids, str(pr.packets), f"{pr.bytes:,}",
                f"{pr.pct_bytes:.1f}%", str(pr.streams), str(pr.errors),
            )
            for c, v in enumerate(vals):
                self._proc_tbl.setItem(r, c, QTableWidgetItem(v))

        size_list = sizes or []
        self._size_tbl.setRowCount(len(size_list))
        for r, sz in enumerate(size_list):
            vals = (sz.label, str(sz.packets), f"{sz.pct_packets:.1f}%", str(sz.min_len), f"{sz.avg_len:.1f}", str(sz.max_len))
            for c, v in enumerate(vals):
                self._size_tbl.setItem(r, c, QTableWidgetItem(v))
