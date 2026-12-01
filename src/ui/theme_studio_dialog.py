"""Interactive Theme Studio Dialog — live preview for all 11 themes + Designer Customizer.

Supports: Accent Override, Font Family, Font Scale, Corner Radius, UI Density,
Crisp High-Contrast Borders, and Export / Import Theme Preset (.json).
Zero inline stylesheets (uses QPainter swatch strips and standard QSS roles).
"""
from __future__ import annotations

import json
from pathlib import Path

from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPaintEvent, QPen
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from core.curated_themes import (
    ACCENT_OVERRIDES,
    CURATED_THEMES,
    DENSITY_MODES,
    FONT_FAMILIES,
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
    """Visual Theme Picker & Live Designer Customizer for all 11 WinClientTool themes."""

    def __init__(self, app_instance, parent=None) -> None:
        super().__init__(parent)
        self._app = app_instance
        self._orig_theme = app_instance.theme.current_theme
        self._orig_accent = app_instance.theme.accent_override
        self._orig_scale = app_instance.theme.font_scale
        self._orig_radius = app_instance.theme.radius_mode
        self._orig_density = app_instance.theme.density
        self._orig_family = app_instance.theme.font_family
        self._orig_crisp = app_instance.theme.crisp_borders
        self._selected_theme = self._orig_theme
        self._card_buttons: dict[str, QPushButton] = {}

        self.setWindowTitle("Theme Studio — 11 Themes & Designer Customizer")
        self.resize(820, 620)

        root = QVBoxLayout(self)
        root.setSpacing(10)

        intro = QLabel(
            "Pick any of the 11 WCAG-verified themes below for an instant live preview, "
            "or fine-tune Accent Color, Typography, Density, Corner Style, and Border Contrast."
        )
        intro.setObjectName("controlDescription")
        intro.setWordWrap(True)
        root.addWidget(intro)

        # Customizer panel (2 clean rows)
        cust_frame = QFrame(self)
        cust_frame.setObjectName("secFilterBar")
        cust_outer = QVBoxLayout(cust_frame)
        cust_outer.setContentsMargins(10, 8, 10, 8)
        cust_outer.setSpacing(6)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        row1.addWidget(QLabel("Accent:"))
        self._accent_combo = QComboBox()
        for aid, (alabel, _d, _l) in ACCENT_OVERRIDES.items():
            self._accent_combo.addItem(alabel, aid)
        self._accent_combo.setCurrentIndex(max(0, self._accent_combo.findData(self._orig_accent)))
        self._accent_combo.setToolTip("Override the active theme's primary accent color")
        self._accent_combo.setAccessibleName("Custom Accent Override")
        self._accent_combo.currentIndexChanged.connect(self._preview_current)
        row1.addWidget(self._accent_combo)

        row1.addWidget(QLabel("Font:"))
        self._family_combo = QComboBox()
        for flabel, fval in FONT_FAMILIES:
            self._family_combo.addItem(flabel, fval)
        self._family_combo.setCurrentIndex(max(0, self._family_combo.findData(self._orig_family)))
        self._family_combo.setToolTip("Choose the global UI typeface")
        self._family_combo.setAccessibleName("Global UI Font Family")
        self._family_combo.currentIndexChanged.connect(self._preview_current)
        row1.addWidget(self._family_combo)

        row1.addWidget(QLabel("Scale:"))
        self._scale_combo = QComboBox()
        for slabel, sval in FONT_SCALES:
            self._scale_combo.addItem(slabel, sval)
        self._scale_combo.setCurrentIndex(max(0, self._scale_combo.findData(self._orig_scale)))
        self._scale_combo.setToolTip("Scale UI font sizes across the entire application")
        self._scale_combo.setAccessibleName("Global UI Font Scale")
        self._scale_combo.currentIndexChanged.connect(self._preview_current)
        row1.addWidget(self._scale_combo)
        row1.addStretch(1)
        cust_outer.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(8)
        row2.addWidget(QLabel("Corners:"))
        self._radius_combo = QComboBox()
        for rlabel, rval in RADIUS_MODES:
            self._radius_combo.addItem(rlabel, rval)
        self._radius_combo.setCurrentIndex(max(0, self._radius_combo.findData(self._orig_radius)))
        self._radius_combo.setToolTip("Choose Sharp (2px), Modern (6px), or Soft (10px) button and card corners")
        self._radius_combo.setAccessibleName("Corner Radius Style")
        self._radius_combo.currentIndexChanged.connect(self._preview_current)
        row2.addWidget(self._radius_combo)

        row2.addWidget(QLabel("Density:"))
        self._density_combo = QComboBox()
        for dlabel, dval in DENSITY_MODES:
            self._density_combo.addItem(dlabel, dval)
        self._density_combo.setCurrentIndex(max(0, self._density_combo.findData(self._orig_density)))
        self._density_combo.setToolTip("Adjust padding density across buttons, tabs, and lists")
        self._density_combo.setAccessibleName("UI Spacing Density")
        self._density_combo.currentIndexChanged.connect(self._preview_current)
        row2.addWidget(self._density_combo)

        self._crisp_chk = QCheckBox("Crisp Borders")
        self._crisp_chk.setChecked(self._orig_crisp)
        self._crisp_chk.setToolTip("Increase border contrast for sharper separation on bright or low-contrast monitors")
        self._crisp_chk.toggled.connect(self._preview_current)
        row2.addWidget(self._crisp_chk)

        row2.addStretch(1)

        exp_btn = QPushButton("Export...")
        exp_btn.setObjectName("compactBtn")
        exp_btn.setToolTip("Export your current Theme Studio preset to a JSON file")
        exp_btn.clicked.connect(self._export_preset)
        row2.addWidget(exp_btn)

        imp_btn = QPushButton("Import...")
        imp_btn.setObjectName("compactBtn")
        imp_btn.setToolTip("Import a previously saved Theme Studio preset JSON file")
        imp_btn.clicked.connect(self._import_preset)
        row2.addWidget(imp_btn)

        reset_btn = QPushButton("Reset Style")
        reset_btn.setObjectName("compactBtn")
        reset_btn.setToolTip("Reset Accent, Typography, Corners, Density, and Crisp Borders back to theme defaults")
        reset_btn.clicked.connect(self._reset_customizations)
        row2.addWidget(reset_btn)
        cust_outer.addLayout(row2)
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
            density=str(self._density_combo.currentData() or "standard"),
            font_family=str(self._family_combo.currentData() or "Segoe UI"),
            crisp_borders=self._crisp_chk.isChecked(),
        )

    def _reset_customizations(self) -> None:
        self._accent_combo.setCurrentIndex(0)
        self._family_combo.setCurrentIndex(0)
        self._scale_combo.setCurrentIndex(1)
        self._radius_combo.setCurrentIndex(1)
        self._density_combo.setCurrentIndex(1)
        self._crisp_chk.setChecked(False)
        self._preview_current()

    def _export_preset(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Theme Preset", "winclienttool_theme.json", "JSON Files (*.json)")
        if not path:
            return
        data = {
            "theme": self._selected_theme,
            "accent_override": str(self._accent_combo.currentData() or ""),
            "font_family": str(self._family_combo.currentData() or "Segoe UI"),
            "font_scale": int(self._scale_combo.currentData() or 100),
            "radius_mode": str(self._radius_combo.currentData() or "modern"),
            "density": str(self._density_combo.currentData() or "standard"),
            "crisp_borders": self._crisp_chk.isChecked(),
        }
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _import_preset(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import Theme Preset", "", "JSON Files (*.json)")
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            if data.get("theme") in self._app.theme.THEMES:
                self._selected_theme = data["theme"]
            for combo, key in (
                (self._accent_combo, "accent_override"),
                (self._family_combo, "font_family"),
                (self._scale_combo, "font_scale"),
                (self._radius_combo, "radius_mode"),
                (self._density_combo, "density"),
            ):
                if key in data:
                    idx = combo.findData(data[key])
                    if idx >= 0:
                        combo.setCurrentIndex(idx)
            if "crisp_borders" in data:
                self._crisp_chk.setChecked(bool(data["crisp_borders"]))
            self._select_theme(self._selected_theme)
        except Exception as exc:
            QMessageBox.warning(self, "Could Not Import Preset", str(exc))

    def _on_save(self) -> None:
        self._preview_current()
        self._app.config.set("app.theme", self._selected_theme)
        self._app.config.set("app.theme_accent", str(self._accent_combo.currentData() or ""))
        self._app.config.set("app.theme_font_family", str(self._family_combo.currentData() or "Theme Default"))
        self._app.config.set("app.theme_font_scale", int(self._scale_combo.currentData() or 100))
        self._app.config.set("app.theme_radius_mode", str(self._radius_combo.currentData() or "modern"))
        self._app.config.set("app.theme_density", str(self._density_combo.currentData() or "standard"))
        self._app.config.set("app.theme_crisp_borders", self._crisp_chk.isChecked())
        self._app.config.save()
        self.accept()

    def _on_cancel(self) -> None:
        self._app.theme.apply_theme(
            self._orig_theme,
            accent_override=self._orig_accent,
            font_scale=self._orig_scale,
            radius_mode=self._orig_radius,
            density=self._orig_density,
            font_family=self._orig_family,
            crisp_borders=self._orig_crisp,
        )
        self.reject()
