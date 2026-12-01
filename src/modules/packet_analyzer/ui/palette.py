"""Theme-aware QColor / QBrush resolver for Packet Analyzer color rules and painters."""
from __future__ import annotations

from PyQt6.QtGui import QBrush, QColor

from core import semantic_colors
from modules.packet_analyzer.store.color_rules import DEFAULT_COLOR_RULES


class PacketPalette:
    """Caches QBrush pairs for the 14 priority color rules per active theme."""

    def __init__(self, theme: str = "dark") -> None:
        self._theme = theme
        self._brushes: dict[int, tuple[QBrush, QBrush, QColor]] = {}
        self.set_theme(theme)

    @property
    def theme(self) -> str:
        return self._theme

    def set_theme(self, theme: str) -> None:
        from core.curated_themes import is_light_theme
        self._theme = theme or "dark"
        is_light = is_light_theme(self._theme)
        self._brushes.clear()
        for idx, rule in enumerate(DEFAULT_COLOR_RULES):
            bg = QColor(rule.light_bg if is_light else rule.dark_bg)
            fg = QColor(rule.light_fg if is_light else rule.dark_fg)
            accent = QColor(rule.light_accent if is_light else rule.dark_accent)
            self._brushes[idx] = (QBrush(bg), QBrush(fg), accent)

    def brushes_for_rule(self, rule_idx: int) -> tuple[QBrush, QBrush, QColor] | None:
        return self._brushes.get(rule_idx)

    def _active_theme_key(self) -> str:
        t = self._theme or semantic_colors.current_theme()
        return t if t in semantic_colors.CHROME_PALETTES else "dark"

    def chrome(self, key: str) -> QColor:
        return QColor(semantic_colors.CHROME_PALETTES[self._active_theme_key()][key])

    def semantic(self, key: str) -> QColor:
        return QColor(semantic_colors.SEMANTIC_PALETTES[self._active_theme_key()][key])

    def chart(self, index: int) -> QColor:
        series = semantic_colors.CHART_SERIES[self._active_theme_key()]
        return QColor(series[index % len(series)])
