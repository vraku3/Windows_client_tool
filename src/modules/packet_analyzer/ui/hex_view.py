"""Theme-aware QPainter virtualized Hex + ASCII Packet Bytes Inspector."""
from __future__ import annotations

from PyQt6.QtCore import QRect, Qt, pyqtSignal
from PyQt6.QtGui import QFont, QFontMetrics, QMouseEvent, QPainter, QPaintEvent
from PyQt6.QtWidgets import QAbstractScrollArea

from modules.packet_analyzer.ui.palette import PacketPalette


class HexViewWidget(QAbstractScrollArea):
    """Synchronized Hex + ASCII byte inspector (clicks emit byte offset)."""

    byte_clicked = pyqtSignal(int)

    def __init__(self, palette: PacketPalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette
        self._data: bytes = b""
        self._hl_start: int = -1
        self._hl_len: int = 0
        self._font = QFont("Consolas", 10)
        self._font.setStyleHint(QFont.StyleHint.Monospace)
        self._base_font_pt = 10
        self._char_w = 8
        self._line_h = 18
        self._recalc_metrics()

        self.setAccessibleName("Packet Bytes Hex and ASCII View")
        self.setAccessibleDescription(
            "Displays the raw bytes of the selected packet in hexadecimal and ASCII. "
            "Clicking a protocol field highlights its exact bytes here."
        )
        self.setToolTip(
            "Raw packet bytes (Offset | Hexadecimal | ASCII). Click any byte to highlight its owning protocol field."
        )

    def _recalc_metrics(self) -> None:
        fm = QFontMetrics(self._font)
        self._char_w = max(6, fm.horizontalAdvance("0"))
        self._line_h = max(16, fm.height() + 4)

    def adjust_font_size(self, delta: int) -> None:
        cur = self._font.pointSize()
        if cur <= 0:
            cur = self._base_font_pt
        new_pt = max(7, min(20, cur + delta))
        self._font.setPointSize(new_pt)
        self._recalc_metrics()
        self._update_scrollbars()
        self.viewport().update()

    def reset_font_size(self) -> None:
        self._font.setPointSize(self._base_font_pt)
        self._recalc_metrics()
        self._update_scrollbars()
        self.viewport().update()

    def set_data(self, raw: bytes) -> None:
        self._data = raw or b""
        self._hl_start = -1
        self._hl_len = 0
        self._update_scrollbars()
        self.viewport().update()

    def set_highlight(self, offset: int, length: int) -> None:
        self._hl_start = offset
        self._hl_len = max(0, length)
        if offset >= 0 and len(self._data) > 0:
            row = offset // 16
            sb = self.verticalScrollBar()
            if sb is not None:
                sb.setValue(max(0, row - 2))
        self.viewport().update()

    def _total_rows(self) -> int:
        return (len(self._data) + 15) // 16 if self._data else 0

    def _update_scrollbars(self) -> None:
        rows = self._total_rows()
        visible_rows = max(1, self.viewport().height() // self._line_h)
        sb = self.verticalScrollBar()
        if sb is not None:
            sb.setRange(0, max(0, rows - visible_rows))
            sb.setPageStep(visible_rows)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._update_scrollbars()

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self.viewport())
        painter.setFont(self._font)

        bg = self._palette.chrome("surface")
        fg = self._palette.chrome("text")
        muted = self._palette.chrome("text_muted")
        hl_bg = self._palette.semantic("match")
        hl_bg.setAlpha(75)

        painter.fillRect(self.viewport().rect(), bg)

        if not self._data:
            painter.setPen(muted)
            painter.drawText(
                self.viewport().rect().adjusted(12, 12, -12, -12),
                Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft,
                "Select a packet to inspect its raw Hex & ASCII bytes.",
            )
            return

        sb = self.verticalScrollBar()
        first_row = sb.value() if sb is not None else 0
        visible_rows = (self.viewport().height() // self._line_h) + 2
        total_rows = self._total_rows()

        x_off = 10
        x_hex = x_off + 7 * self._char_w
        x_asc = x_hex + (16 * 3 + 2) * self._char_w

        hl_end = self._hl_start + self._hl_len

        for r in range(first_row, min(total_rows, first_row + visible_rows)):
            y = (r - first_row) * self._line_h
            base_off = r * 16
            chunk = self._data[base_off : base_off + 16]

            painter.setPen(muted)
            painter.drawText(x_off, y + self._line_h - 4, f"{base_off:04x}")

            for i, b in enumerate(chunk):
                abs_i = base_off + i
                extra_gap = self._char_w if i >= 8 else 0
                hx = x_hex + i * 3 * self._char_w + extra_gap
                ax = x_asc + i * self._char_w

                if self._hl_start >= 0 and self._hl_start <= abs_i < hl_end:
                    painter.fillRect(QRect(hx - 2, y + 1, self._char_w * 2 + 4, self._line_h - 2), hl_bg)
                    painter.fillRect(QRect(ax, y + 1, self._char_w, self._line_h - 2), hl_bg)

                painter.setPen(fg)
                painter.drawText(hx, y + self._line_h - 4, f"{b:02x}")
                ch = chr(b) if 32 <= b <= 126 else "."
                painter.setPen(fg if 32 <= b <= 126 else muted)
                painter.drawText(ax, y + self._line_h - 4, ch)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if not self._data:
            return
        pos = event.position()
        sb = self.verticalScrollBar()
        first_row = sb.value() if sb is not None else 0
        row = first_row + int(pos.y() // self._line_h)
        x = int(pos.x())
        x_hex = 10 + 7 * self._char_w
        x_asc = x_hex + (16 * 3 + 2) * self._char_w

        col = -1
        if x >= x_asc:
            col = (x - x_asc) // self._char_w
        elif x >= x_hex:
            rel = x - x_hex
            if rel > 8 * 3 * self._char_w:
                rel -= self._char_w
            col = rel // (3 * self._char_w)

        if 0 <= col < 16:
            idx = row * 16 + col
            if 0 <= idx < len(self._data):
                self.byte_clicked.emit(idx)
        super().mousePressEvent(event)
