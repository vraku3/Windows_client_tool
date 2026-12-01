"""Discreet click-through QPainter Volume OSD Overlay for Shared Volume (Volum Comun).

Appears briefly (1.6s) in the top-right corner of the primary screen when the
keyboard volume wheel adjusts multiple audio outputs simultaneously, without
stealing focus from games or full-screen apps. Zero inline stylesheets.
"""
from __future__ import annotations

from PyQt6.QtCore import QRectF, Qt, QTimer
from PyQt6.QtGui import QColor, QFont, QPainter, QPainterPath, QPaintEvent, QPen
from PyQt6.QtWidgets import QApplication, QWidget

from core.semantic_colors import CHROME_PALETTES, SEMANTIC_PALETTES
from modules.shared_volume.audio_engine import AudioOutput


class VolumeOsdOverlay(QWidget):
    """Frameless, click-through, auto-hiding multi-output volume HUD."""

    def __init__(self, theme: str = "dark", parent=None) -> None:
        super().__init__(parent)
        self._theme = theme if theme in CHROME_PALETTES else "dark"
        self._rows: list[AudioOutput] = []
        self._header_text = "Shared Volume"

        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.Tool
            | Qt.WindowType.WindowDoesNotAcceptFocus
            | Qt.WindowType.WindowTransparentForInput
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)

        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.setInterval(1600)
        self._hide_timer.timeout.connect(self.hide)

    def set_theme(self, theme: str) -> None:
        self._theme = theme if theme in CHROME_PALETTES else "dark"
        if self.isVisible():
            self.update()

    def show_levels(self, outputs: list[AudioOutput], header: str = "Shared Volume") -> None:
        self._rows = list(outputs[:8])
        self._header_text = header
        width = 330
        row_h = 34
        height = 40 + max(1, len(self._rows)) * row_h + 10
        self.resize(width, height)

        screen = QApplication.primaryScreen()
        if screen is not None:
            geo = screen.availableGeometry()
            x = geo.right() - width - 20
            y = geo.top() + 24
            self.move(x, y)

        self.show()
        self.update()
        self._hide_timer.start()

    def paintEvent(self, event: QPaintEvent) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        chrome = CHROME_PALETTES[self._theme]
        sem = SEMANTIC_PALETTES[self._theme]

        bg = QColor(chrome["surface"])
        bg.setAlpha(235)
        border = QColor(chrome["outline"])
        text_c = QColor(chrome["text"])
        muted_c = QColor(chrome["text_muted"])
        track_c = QColor(chrome["surface_alt"])
        accent_c = QColor(sem["info"])
        mute_c = QColor(sem["warning"])

        rect = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        path = QPainterPath()
        path.addRoundedRect(rect, 10, 10)
        p.fillPath(path, bg)
        p.setPen(QPen(border, 1.2))
        p.drawPath(path)

        # Header
        hdr_font = QFont("Segoe UI", 9, QFont.Weight.DemiBold)
        p.setFont(hdr_font)
        p.setPen(text_c)
        p.drawText(QRectF(14, 10, rect.width() - 28, 22), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._header_text)

        if not self._rows:
            p.setPen(muted_c)
            p.drawText(QRectF(14, 38, rect.width() - 28, 24), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, "No included audio outputs.")
            return

        name_font = QFont("Segoe UI", 8)
        pct_font = QFont("Segoe UI", 8, QFont.Weight.Bold)
        y = 38.0
        bar_w = rect.width() - 28.0
        for out in self._rows:
            p.setFont(name_font)
            p.setPen(muted_c if out.muted else text_c)
            short_name = out.name if len(out.name) <= 34 else out.name[:31] + "..."
            p.drawText(QRectF(14, y, bar_w - 48, 16), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, short_name)

            p.setFont(pct_font)
            p.setPen(mute_c if out.muted else accent_c)
            pct_str = "MUTE" if out.muted else f"{out.volume_pct}%"
            p.drawText(QRectF(14 + bar_w - 48, y, 48, 16), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, pct_str)

            # Bar background
            bar_rect = QRectF(14, y + 19, bar_w, 7)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(track_c)
            p.drawRoundedRect(bar_rect, 3.5, 3.5)

            # Bar fill
            fill_w = bar_w * (max(0, min(100, out.volume_pct)) / 100.0)
            if fill_w > 1.0:
                p.setBrush(mute_c if out.muted else accent_c)
                p.drawRoundedRect(QRectF(14, y + 19, fill_w, 7), 3.5, 3.5)

            y += 34.0
