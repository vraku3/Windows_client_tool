"""Interactive Theme Studio Dialog — live preview for all 11 themes + Accent, Font Scale & Corner Radius.

Zero inline stylesheets (uses QPainter swatch strips and standard QSS roles).
"""
from __future__ import annotations

from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPaintEvent, QPen
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from core.curated_themes import (
    ACCENT_OVERRIDES,
    CURATED_THEMES,
    FONT_SCALES,
    RADIUS_MODES,
)
from core.phosphor import LABELS
from core.semantic_colors import CHROME_PALETTES, PANE_BACKGROUND, SEMANTIC_PALETTES


class _ThemeSwatchStrip(QWidget):
    """QPainter 6-dot color preview strip (Canvas, Surface, Accent, Success, Warning, Error)."""

    def __init__(self, theme_id: str, parent=None) -> None:
        super().__init__(parent)
        self._theme_id = theme_id
        self.setFixedHeight(22)
        self.setMinimumWidth(140)

    def paintEvent(self, event: QPaintEvent) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        bg = PANE_BACKGROUND.get(self._theme_id, "#0d1117")
        chr_p = CHROME_PALETTES.get(self._theme_id, CHROME_PALETTES["dark"])
        sem_p = SEMANTIC_PALETTES.get(self._theme_id, SEMANTIC_PALETTES["dark"])
        spec = CURATED_THEMES.get(self._theme_id)
        accent = spec.accent if spec else sem_p["info"]

        swatches = (bg, chr_p["surface"], accent, sem_p["success"], sem_p["warning"], sem_p["error"])
        border = QColor(chr_p["outline"])
        x = 2.0
        for hex_c in swatches:
            p.setBrush(QColor(hex_c))
            p.setPen(QPen(border, 1.0))
            p.drawRoundedRect(QRectF(x, 3.0, 18.0, 16.0), 4.0, 4.0)
            x += 22.0


class ThemeStudioDialog(QDialog):
    """Visual Theme Picker & Live Customizer for all 11 WinClientTool themes."""

    def __init__(self, app_instance, parent=None) -> None:
        super().__init__(parent)
        self._app = app_instance
        self._orig_theme = app_instance.theme.current_theme
        self._orig_accent = app_instance.theme.accent_override
        self._orig_scale = app_instance.theme.font_scale
        self._orig_radius = app_instance.theme.radius_mode
        self._selected_theme = self._orig_theme
        self._card_buttons: dict[str, QPushButton] = {}

        self.setWindowTitle("Theme Studio — 11 Themes & Live Customizer")
        self.resize(760, 560)

        root = QVBoxLayout(self)
        root.setSpacing(10)

        intro = QLabel(
            "Pick any of the 11 WCAG-verified themes below for an instant live preview, "
            "or customize your Accent Color, UI Font Scale, and Corner Style."
        )
        intro.setObjectName("controlDescription")
        intro.setWordWrap(True)
        root.addWidget(intro)

        # Customizer bar: Accent Override, Font Scale, Corner Radius, Reset
        cust_frame = QFrame(self)
        cust_frame.setObjectName("secFilterBar")
        cust_lay = QHBoxLayout(cust_frame)
        cust_lay.setContentsMargins(10, 8, 10, 8)
        cust_lay.setSpacing(10)

        cust_lay.addWidget(QLabel("Accent:"))
        self._accent_combo = QComboBox()
        for aid, (alabel, _d, _l) in ACCENT_OVERRIDES.items():
            self._accent_combo.addItem(alabel, aid)
        a_idx = self._accent_combo.findData(self._orig_accent)
        self._accent_combo.setCurrentIndex(max(0, a_idx))
        self._accent_combo.setToolTip("Override the active theme's primary accent color")
        self._accent_combo.setAccessibleName("Custom Accent Override")
        self._accent_combo.currentIndexChanged.connect(self._preview_current)
        cust_lay.addWidget(self._accent_combo)

        cust_lay.addWidget(QLabel("Font Size:"))
        self._scale_combo = QComboBox()
        for slabel, sval in FONT_SCALES:
            self._scale_combo.addItem(slabel, sval)
        s_idx = self._scale_combo.findData(self._orig_scale)
        self._scale_combo.setCurrentIndex(max(0, s_idx))
        self._scale_combo.setToolTip("Scale UI font sizes across the entire application")
        self._scale_combo.setAccessibleName("Global UI Font Scale")
        self._scale_combo.currentIndexChanged.connect(self._preview_current)
        cust_lay.addWidget(self._scale_combo)

        cust_lay.addWidget(QLabel("Corners:"))
        self._radius_combo = QComboBox()
        for rlabel, rval in RADIUS_MODES:
            self._radius_combo.addItem(rlabel, rval)
        r_idx = self._radius_combo.findData(self._orig_radius)
        self._radius_combo.setCurrentIndex(max(0, r_idx))
        self._radius_combo.setToolTip("Choose Sharp (2px), Modern (6px), or Soft (10px) button and card corners")
        self._radius_combo.setAccessibleName("Corner Radius Style")
        self._radius_combo.currentIndexChanged.connect(self._preview_current)
        cust_lay.addWidget(self._radius_combo)

        cust_lay.addStretch(1)
        reset_btn = QPushButton("Reset Style")
        reset_btn.setObjectName("compactBtn")
        reset_btn.setToolTip("Reset Accent, Font Size, and Corners back to theme defaults")
        reset_btn.clicked.connect(self._reset_customizations)
        cust_lay.addWidget(reset_btn)
        root.addWidget(cust_frame)

        # Theme Swatch Grid
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        grid_host = QWidget()
        grid = QGridLayout(grid_host)
        grid.setSpacing(8)

        taglines = {
            "dark": "Classic GitHub-inspired slate dark",
            "light": "Clean Windows 11 Fluent Slate light",
            "green": "Retro green CRT terminal phosphor",
            "amber": "Warm amber CRT terminal phosphor",
            "blue": "Ice-blue CRT terminal phosphor",
            "mono": "High-contrast monochrome terminal",
        }

        for idx, tid in enumerate(self._app.theme.THEMES):
            card = QFrame(grid_host)
            card.setObjectName("paSampleCard")
            clay = QVBoxLayout(card)
            clay.setContentsMargins(10, 8, 10, 8)
            clay.setSpacing(5)

            top = QHBoxLayout()
            title = QLabel(LABELS.get(tid, tid))
            title.setObjectName("secCardTitle")
            top.addWidget(title, 1)

            btn = QPushButton("Active" if tid == self._selected_theme else "Preview")
            btn.setObjectName("secPrimaryBtn" if tid == self._selected_theme else "compactBtn")
            btn.setToolTip(f"Switch live preview to the '{LABELS.get(tid, tid)}' theme")
            btn.clicked.connect(lambda _c=False, t=tid: self._select_theme(t))
            self._card_buttons[tid] = btn
            top.addWidget(btn)
            clay.addLayout(top)

            spec = CURATED_THEMES.get(tid)
            desc = QLabel(spec.tagline if spec else taglines.get(tid, ""))
            desc.setObjectName("controlDescription")
            desc.setWordWrap(True)
            clay.addWidget(desc)

            clay.addWidget(_ThemeSwatchStrip(tid, card))
            grid.addWidget(card, idx // 2, idx % 2)

        scroll.setWidget(grid_host)
        root.addWidget(scroll, 1)

        # Bottom Save / Cancel
        footer = QHBoxLayout()
        footer.addStretch(1)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setObjectName("compactBtn")
        cancel_btn.setToolTip("Revert to your previous theme and close")
        cancel_btn.clicked.connect(self._on_cancel)
        footer.addWidget(cancel_btn)

        save_btn = QPushButton("Save & Apply")
        save_btn.setObjectName("secPrimaryBtn")
        save_btn.setToolTip("Save the selected theme and customizations permanently")
        save_btn.clicked.connect(self._on_save)
        footer.addWidget(save_btn)
        root.addLayout(footer)

    def _select_theme(self, theme_id: str) -> None:
        self._selected_theme = theme_id
        for tid, btn in self._card_buttons.items():
            is_sel = tid == theme_id
            btn.setText("Active" if is_sel else "Preview")
            btn.setObjectName("secPrimaryBtn" if is_sel else "compactBtn")
            st = btn.style()
            if st is not None:
                st.unpolish(btn)
                st.polish(btn)
        self._preview_current()

    def _preview_current(self) -> None:
        self._app.theme.apply_theme(
            self._selected_theme,
            accent_override=str(self._accent_combo.currentData() or ""),
            font_scale=int(self._scale_combo.currentData() or 100),
            radius_mode=str(self._radius_combo.currentData() or "modern"),
        )

    def _reset_customizations(self) -> None:
        self._accent_combo.setCurrentIndex(0)
        self._scale_combo.setCurrentIndex(1)  # 100%
        self._radius_combo.setCurrentIndex(1)  # modern
        self._preview_current()

    def _on_save(self) -> None:
        self._preview_current()
        self._app.config.set("app.theme", self._selected_theme)
        self._app.config.set("app.theme_accent", str(self._accent_combo.currentData() or ""))
        self._app.config.set("app.theme_font_scale", int(self._scale_combo.currentData() or 100))
        self._app.config.set("app.theme_radius_mode", str(self._radius_combo.currentData() or "modern"))
        self._app.config.save()
        self.accept()

    def _on_cancel(self) -> None:
        self._app.theme.apply_theme(
            self._orig_theme,
            accent_override=self._orig_accent,
            font_scale=self._orig_scale,
            radius_mode=self._orig_radius,
        )
        self.reject()
