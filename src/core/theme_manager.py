import logging
import os
from typing import Optional

from PyQt6.QtCore import QObject, pyqtSignal

from core import curated_themes, phosphor
from core.semantic_colors import (
    CHROME_PALETTES,
    PANE_BACKGROUND,
    SEMANTIC_PALETTES,
    set_theme as _set_semantic_theme,
)
from PyQt6.QtGui import QColor, QPalette
from PyQt6.QtWidgets import QApplication

logger = logging.getLogger(__name__)


class ThemeManager(QObject):
    """Manages dark/light/curated/phosphor theme switching via QSS stylesheets."""

    #: Emitted with the new theme name once a theme has actually been applied.
    #: A stylesheet reaches everything that paints through the style and
    #: nothing else, so custom painters -- PerfMon's charts, TreeSize's
    #: proportion-bar delegate -- need telling. Not emitted when the sheet
    #: could not be loaded: nothing changed, and a listener that repainted
    #: would be acting on a theme that is not in force.
    theme_changed = pyqtSignal(str)

    THEMES = (
        ("dark", "light")
        + tuple(curated_themes.CURATED_THEMES)
        + tuple(phosphor.PHOSPHOR_THEMES)
    )

    def __init__(self, styles_dir: str):
        super().__init__()
        self._styles_dir = styles_dir
        self._current_theme: str = "dark"
        self._accent_override: str = ""
        self._font_scale: int = 100
        self._radius_mode: str = "modern"
        self._density: str = "standard"
        self._font_family: str = "Theme Default"
        self._crisp_borders: bool = False

    @property
    def current_theme(self) -> str:
        return self._current_theme

    @property
    def accent_override(self) -> str:
        return self._accent_override

    @property
    def font_scale(self) -> int:
        return self._font_scale

    @property
    def radius_mode(self) -> str:
        return self._radius_mode

    @property
    def density(self) -> str:
        return self._density

    @property
    def font_family(self) -> str:
        return self._font_family

    @property
    def crisp_borders(self) -> bool:
        return self._crisp_borders

    def apply_theme(
        self,
        theme: str,
        accent_override: Optional[str] = None,
        font_scale: Optional[int] = None,
        radius_mode: Optional[str] = None,
        density: Optional[str] = None,
        font_family: Optional[str] = None,
        crisp_borders: Optional[bool] = None,
    ) -> None:
        if theme not in self.THEMES:
            logger.warning("Unknown theme '%s', falling back to dark", theme)
            theme = "dark"
        if accent_override is not None:
            self._accent_override = accent_override
        if font_scale is not None:
            self._font_scale = int(font_scale)
        if radius_mode is not None:
            self._radius_mode = radius_mode
        if density is not None:
            self._density = density
        if font_family is not None:
            self._font_family = font_family
        if crisp_borders is not None:
            self._crisp_borders = bool(crisp_borders)

        is_phosphor = theme in phosphor.PHOSPHOR_THEMES
        is_curated = theme in curated_themes.CURATED_THEMES
        if is_phosphor:
            base_file = "dark.qss"
        elif is_curated:
            base_file = f"{curated_themes.CURATED_THEMES[theme].base}.qss"
        else:
            base_file = f"{theme}.qss"

        qss_path = os.path.join(self._styles_dir, base_file)
        stylesheet = self._load_qss(qss_path)
        if stylesheet is not None:
            if is_phosphor:
                stylesheet = phosphor.recolour_qss(stylesheet, theme)
            elif is_curated:
                stylesheet = curated_themes.recolour_qss(stylesheet, theme)
            stylesheet = curated_themes.apply_customizations(
                stylesheet,
                theme,
                accent_override=self._accent_override,
                font_scale=self._font_scale,
                radius_mode=self._radius_mode,
                density=self._density,
                font_family=self._font_family,
                crisp_borders=self._crisp_borders,
            )
            # Colours applied from Python cannot come from the sheet; keep the
            # semantic palette in step before anyone repaints with it.
            _set_semantic_theme(theme)
            app = QApplication.instance()
            if app:
                app.setPalette(self._build_palette(theme))
                app.setStyleSheet(stylesheet)
                self._sync_windows_titlebars(theme)
            self._current_theme = theme
            logger.info("Applied theme: %s", theme)
            self.theme_changed.emit(theme)
        else:
            logger.error("Failed to load theme '%s' from %s", theme, qss_path)

    @staticmethod
    def _sync_windows_titlebars(theme: str) -> None:
        """Sync Windows 11 native title bar dark/light mode via DWMWA_USE_IMMERSIVE_DARK_MODE."""
        try:
            import ctypes
            import sys
            if sys.platform != "win32":
                return
            app = QApplication.instance()
            if app is None:
                return
            dwmapi = ctypes.windll.dwmapi
            use_dark = ctypes.c_int(0 if curated_themes.is_light_theme(theme) else 1)
            for w in app.topLevelWidgets():
                if w.isWindow() and w.isVisible():
                    try:
                        hwnd = int(w.winId())
                        if hwnd:
                            # Attribute 20 (Win11 / Win10 20H1+)
                            dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(use_dark), ctypes.sizeof(use_dark))
                    except Exception:
                        logger.warning("_sync_windows_titlebars: int() failed", exc_info=True)
        except Exception:
            logger.warning("_sync_windows_titlebars: import() failed", exc_info=True)

    @staticmethod
    def _build_palette(theme: str) -> QPalette:
        """Build an application QPalette matching the active theme so widgets/HTML
        falling back to QPalette never inherit Windows light-mode black text on dark."""
        bg = PANE_BACKGROUND.get(theme, PANE_BACKGROUND["dark"])
        chr_p = CHROME_PALETTES.get(theme, CHROME_PALETTES["dark"])
        sem_p = SEMANTIC_PALETTES.get(theme, SEMANTIC_PALETTES["dark"])

        pal = QPalette()
        is_light = curated_themes.is_light_theme(theme)
        spec = curated_themes.CURATED_THEMES.get(theme)
        btn_bg = chr_p["surface"] if is_light else (spec.elevated if spec else "#21262d")
        highlight = spec.accent if spec else ("#0969da" if is_light else "#1f6feb")
        disabled_text = "#8c98a8" if is_light else "#6e7681"
        base_col = chr_p["surface"] if is_light else bg
        alt_col = bg if is_light else chr_p["surface"]

        roles = (
            (QPalette.ColorRole.Window, bg),
            (QPalette.ColorRole.WindowText, chr_p["text"]),
            (QPalette.ColorRole.Base, base_col),
            (QPalette.ColorRole.AlternateBase, alt_col),
            (QPalette.ColorRole.Text, chr_p["text"]),
            (QPalette.ColorRole.Button, btn_bg),
            (QPalette.ColorRole.ButtonText, chr_p["text"]),
            (QPalette.ColorRole.BrightText, "#ffffff" if not is_light else "#16202a"),
            (QPalette.ColorRole.Highlight, highlight),
            (QPalette.ColorRole.HighlightedText, "#ffffff"),
            (QPalette.ColorRole.ToolTipBase, "#16202a" if is_light else chr_p["surface"]),
            (QPalette.ColorRole.ToolTipText, "#f3f6fa" if is_light else chr_p["text"]),
            (QPalette.ColorRole.PlaceholderText, chr_p["text_muted"]),
            (QPalette.ColorRole.Link, sem_p["info"]),
            (QPalette.ColorRole.LinkVisited, sem_p["match"]),
        )
        for role, hex_col in roles:
            pal.setColor(role, QColor(hex_col))

        for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText):
            pal.setColor(QPalette.ColorGroup.Disabled, role, QColor(disabled_text))
        return pal

    def _load_qss(self, path: str) -> Optional[str]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read()
        except OSError:
            return None

    def toggle(self) -> str:
        new_theme = "light" if self._current_theme == "dark" else "dark"
        self.apply_theme(new_theme)
        return new_theme
