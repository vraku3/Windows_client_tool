"""Five handcrafted multi-hue themes with full bespoke UI & typography identities (Zero Qt).

Each curated theme transforms the ENTIRE visual language — not just a color tint:
  - nord            (Nordic Editorial — flat Scandinavian minimalism, underline tabs, pill sidebar)
  - dracula         (Dracula Studio Pro — monospace headers, neon-violet top tabs, pink focus rings)
  - catppuccin      (Catppuccin Cozy Plush — macOS/Arc 12px plush cards, floating pill tabs & sidebar)
  - tokyo_night     (Tokyo Cyber Instrument — Bahnschrift geometric type, sharp 2-3px precision UI)
  - solarized_light (Warm Parchment Editorial — Georgia serif headings, zero-glare warm paper)
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Dict, List, Tuple


@dataclass(frozen=True)
class CuratedThemeSpec:
    id: str
    label: str
    tagline: str
    base: str  # "dark" | "light"
    bg: str
    surface: str
    elevated: str
    hover: str
    border: str
    border_strong: str
    text: str
    muted: str
    accent: str
    accent_hover: str
    accent_tint: str
    success: str
    warning: str
    error: str
    info: str
    match: str
    chart_series: Tuple[str, ...]  # 9 entries (8 series + Other)


CURATED_THEMES: Dict[str, CuratedThemeSpec] = {
    "nord": CuratedThemeSpec(
        id="nord",
        label="Nordic Editorial",
        tagline="Scandinavian flat minimalism — frost-cyan accents, underline tabs & pill sidebar",
        base="dark",
        bg="#242933",
        surface="#2e3440",
        elevated="#3b4252",
        hover="#434c5e",
        border="#4c566a",
        border_strong="#5e6a82",
        text="#eceff4",
        muted="#c0cadb",
        accent="#88c0d0",
        accent_hover="#6fb2c4",
        accent_tint="#2e4050",
        success="#a3be8c",
        warning="#ebcb8b",
        error="#e07a84",
        info="#88c0d0",
        match="#c79ec0",
        chart_series=(
            "#88c0d0", "#ebcb8b", "#a3be8c", "#d68fb0",
            "#70d0e0", "#e58875", "#b48ead", "#c9c468", "#b8a39e",
        ),
    ),
    "dracula": CuratedThemeSpec(
        id="dracula",
        label="Dracula Studio Pro",
        tagline="Cyberpunk IDE aesthetic — Cascadia Mono headings, neon violet tabs & pink focus",
        base="dark",
        bg="#191a24",
        surface="#252736",
        elevated="#323548",
        hover="#3e4259",
        border="#4b4e6d",
        border_strong="#62668f",
        text="#f8f8f2",
        muted="#b6bede",
        accent="#bd93f9",
        accent_hover="#a374f5",
        accent_tint="#342b4d",
        success="#50fa7b",
        warning="#f1fa8c",
        error="#ff6e6e",
        info="#8be9fd",
        match="#ff79c6",
        chart_series=(
            "#bd93f9", "#ffb86c", "#50fa7b", "#ff79c6",
            "#8be9fd", "#ff6e6e", "#f1fa8c", "#62d6e8", "#9ea4bf",
        ),
    ),
    "catppuccin": CuratedThemeSpec(
        id="catppuccin",
        label="Catppuccin Cozy Plush",
        tagline="macOS/Arc soft plush — 12px rounded cards, floating pill tabs & warm espresso",
        base="dark",
        bg="#181825",
        surface="#1e1e2e",
        elevated="#313244",
        hover="#3b3d52",
        border="#45475a",
        border_strong="#585b70",
        text="#cdd6f4",
        muted="#a6adc8",
        accent="#89b4fa",
        accent_hover="#74a2f7",
        accent_tint="#27324a",
        success="#a6e3a1",
        warning="#f9e2af",
        error="#f38ba8",
        info="#74c7ec",
        match="#cba6f7",
        chart_series=(
            "#89b4fa", "#fab387", "#a6e3a1", "#f5c2e7",
            "#74c7ec", "#f38ba8", "#cba6f7", "#f9e2af", "#9399b2",
        ),
    ),
    "tokyo_night": CuratedThemeSpec(
        id="tokyo_night",
        label="Tokyo Cyber Instrument",
        tagline="Precision geometric UI — Bahnschrift typography, sharp 3px edges & indigo glow",
        base="dark",
        bg="#15161e",
        surface="#1a1b26",
        elevated="#24283b",
        hover="#2e344d",
        border="#3b4261",
        border_strong="#525c82",
        text="#c0caf5",
        muted="#9aa5ce",
        accent="#7aa2f7",
        accent_hover="#5d8bf4",
        accent_tint="#232c4a",
        success="#9ece6a",
        warning="#e0af68",
        error="#f7768e",
        info="#7dcfff",
        match="#bb9af7",
        chart_series=(
            "#7aa2f7", "#e0af68", "#9ece6a", "#f7768e",
            "#7dcfff", "#ff9e64", "#bb9af7", "#73daca", "#8a95bd",
        ),
    ),
    "solarized_light": CuratedThemeSpec(
        id="solarized_light",
        label="Warm Parchment Editorial",
        tagline="Zero-glare vintage paper — Georgia serif headings, warm sepia ink & amber accents",
        base="light",
        bg="#efe7d0",
        surface="#f7f1df",
        elevated="#e4dabf",
        hover="#dcd1b2",
        border="#cec2a2",
        border_strong="#b8aa87",
        text="#26353a",
        muted="#52666d",
        accent="#196ca8",
        accent_hover="#125382",
        accent_tint="#dde8ef",
        success="#1e7028",
        warning="#8c5400",
        error="#b82324",
        info="#196ca8",
        match="#624ec9",
        chart_series=(
            "#196ca8", "#a65d00", "#1c7038", "#ab2f62",
            "#0c727c", "#b82324", "#624ec9", "#706a00", "#5f747c",
        ),
    ),
}

CURATED_LABELS: Dict[str, str] = {k: v.label for k, v in CURATED_THEMES.items()}

#: Custom accent overrides users can apply on top of any theme in Theme Studio.
ACCENT_OVERRIDES: Dict[str, Tuple[str, str, str]] = {
    "": ("Theme Default", "", ""),
    "blue": ("Fluent Blue", "#388bfd", "#1d5491"),
    "emerald": ("Emerald", "#3fb950", "#176632"),
    "violet": ("Violet", "#a371f7", "#6438b8"),
    "amber": ("Amber", "#e3b341", "#824e00"),
    "crimson": ("Crimson", "#f85149", "#b3202a"),
    "teal": ("Teal", "#2dd4bf", "#0f6e66"),
    "rose": ("Rose", "#f778ba", "#a82d73"),
}

FONT_SCALES: Tuple[Tuple[str, int], ...] = (
    ("90% (Compact)", 90),
    ("100% (Default)", 100),
    ("110% (Comfortable)", 110),
    ("120% (Large)", 120),
)

RADIUS_MODES: Tuple[Tuple[str, str], ...] = (
    ("Sharp (2px)", "sharp"),
    ("Modern (6px)", "modern"),
    ("Soft (10px)", "soft"),
)

DENSITY_MODES: Tuple[Tuple[str, str], ...] = (
    ("Compact", "compact"),
    ("Standard", "standard"),
    ("Comfortable", "comfortable"),
)

FONT_FAMILIES: Tuple[Tuple[str, str], ...] = (
    ("Theme Default", "Theme Default"),
    ("Segoe UI", "Segoe UI"),
    ("Segoe UI Variable", "Segoe UI Variable"),
    ("Bahnschrift (Geometric)", "Bahnschrift"),
    ("Georgia (Editorial Serif)", "Georgia"),
    ("Calibri", "Calibri"),
    ("Cascadia Mono", "Cascadia Mono"),
    ("Consolas", "Consolas"),
)

_HEX_RE = re.compile(r"#[0-9a-fA-F]{6}\b")
_FONT_PX_RE = re.compile(r"(font-size\s*:\s*)(\d+)(px)")
_RADIUS_PX_RE = re.compile(r"(border-(?:top-left-|top-right-)?radius\s*:\s*)(\d+)(px)")
_PAD_2_RE = re.compile(r"(padding\s*:\s*)(\d+)px\s+(\d+)px")


# ---------------------------------------------------------------------------
# Full Bespoke Per-Theme UI & Typography Identities (appended after remapping)
# ---------------------------------------------------------------------------
_THEME_IDENTITY_QSS: Dict[str, str] = {
    "nord": """
/* =========================================================================
   NORDIC EDITORIAL — SCANDINAVIAN ARCHITECTURAL MINIMALISM
   ========================================================================= */
QWidget { font-family: "Segoe UI Variable Text", "Segoe UI", sans-serif; }
QMenuBar, QToolBar {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #232934, stop:1 #1e232c);
    border-bottom: 1px solid #353d4d;
    padding: 3px 8px;
}
QMenuBar::item:selected { background-color: #2e4050; color: #88c0d0; border-radius: 5px; }
QToolButton { border-radius: 7px; padding: 5px 10px; border: 1px solid transparent; }
QToolButton:hover { background-color: #2e3440; border-color: #434c5e; color: #eceff4; }
QToolButton:pressed { background-color: #3b4252; }
QToolButton:checked { background-color: #2e4050; color: #88c0d0; border-color: #5e81ac; }
QStatusBar { background-color: #1c2129; color: #9aa7bd; border-top: 1px solid #323947; }
QMenu {
    background-color: #282e39; border: 1px solid #4c566a; border-bottom-color: #3b4252;
    border-radius: 9px; padding: 6px;
}
QMenu::item { padding: 6px 20px 6px 12px; border-radius: 6px; }
QMenu::item:selected { background-color: #2e4050; color: #88c0d0; }
QMenu::separator { height: 1px; background-color: #3b4252; margin: 5px 8px; }

/* Tactile Arctic Buttons */
QPushButton {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #353c4a, stop:1 #2b313d);
    color: #eceff4; border: 1px solid #434c5e; border-top-color: #4f596e;
    border-radius: 8px; padding: 6px 15px;
}
QPushButton:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #3f4758, stop:1 #343b49);
    border-color: #5e6a82;
}
QPushButton:pressed { background-color: #242933; border-color: #88c0d0; }
QPushButton:disabled { background-color: #262b35; color: #677389; border-color: #323845; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #96ccdb, stop:1 #78b3c4);
    color: #181d24; border: 1px solid #65a0b2; font-weight: bold; border-radius: 8px; padding: 6px 16px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #a7d8e6, stop:1 #88c0d0);
    color: #181d24;
}
QPushButton#dangerButton, QPushButton#_uninstall_btn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #c96b74, stop:1 #ad525b);
    color: #eceff4; border: 1px solid #94424b; font-weight: bold; border-radius: 8px;
}
QPushButton#dangerButton:hover, QPushButton#_uninstall_btn:hover { background-color: #d47881; }
QPushButton#chip, QPushButton#filterChip {
    background-color: #2b313d; color: #c0cadb; border: 1px solid #434c5e; border-radius: 14px; padding: 4px 13px;
}
QPushButton#chip:hover, QPushButton#filterChip:hover { background-color: #353d4c; color: #eceff4; border-color: #88c0d0; }
QPushButton#chip:checked, QPushButton#filterChip:checked {
    background-color: #88c0d0; color: #181d24; border-color: #88c0d0; font-weight: bold;
}
QPushButton#toolCardHeader {
    background-color: #2e3440; color: #eceff4; border: 1px solid #3f4758; border-radius: 8px; padding: 8px 13px;
}
QPushButton#toolCardHeader:hover { background-color: #363e4d; border-color: #88c0d0; }
QPushButton#sidebarGroupHeader { color: #7f8ea6; font-size: 10px; font-weight: bold; padding: 10px 12px 4px 12px; }
QPushButton#sidebarGroupHeader:hover { color: #88c0d0; }

/* Inputs & Form Controls */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #1d222b; color: #eceff4; border: 1px solid #3b4252;
    border-radius: 8px; padding: 5px 11px;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:hover, QSpinBox:focus, QDoubleSpinBox:focus {
    border: 1px solid #88c0d0; background-color: #202630;
}
QComboBox QAbstractItemView {
    background-color: #282e39; color: #eceff4; border: 1px solid #4c566a; border-radius: 8px;
    selection-background-color: #2e4050; selection-color: #88c0d0; padding: 4px;
}
QTextEdit, QPlainTextEdit {
    background-color: #1d222b; color: #eceff4; border: 1px solid #3b4252; border-radius: 8px;
}
QCheckBox::indicator, QRadioButton::indicator {
    background-color: #1d222b; border: 1px solid #5e6a82; border-radius: 4px;
}
QRadioButton::indicator { border-radius: 8px; }
QCheckBox::indicator:hover, QRadioButton::indicator:hover { border-color: #88c0d0; }
QCheckBox::indicator:checked, QRadioButton::indicator:checked { background-color: #88c0d0; border-color: #88c0d0; }

/* Architectural Underline Tabs */
QTabWidget::pane {
    border: 1px solid #353d4d; border-top-color: #434c5e; border-radius: 10px; background-color: #242933;
}
QTabBar::tab {
    background: transparent; color: #9aa7bd; border: none; border-bottom: 2px solid transparent;
    padding: 8px 16px; margin-right: 4px; border-radius: 0px;
}
QTabBar::tab:selected {
    background: transparent; color: #eceff4; font-weight: bold; border-top: none; border-bottom: 2px solid #88c0d0;
}
QTabBar::tab:hover:!selected { background-color: #2c323e; color: #eceff4; border-radius: 7px; }

/* Scandinavian Floating-Pill Sidebar */
QListWidget { background-color: #1f242e; border-right: 1px solid #323947; padding: 6px 4px; }
QListWidget::item { padding: 8px 13px; margin: 2px 7px; border: none; border-radius: 8px; color: #c0cadb; }
QListWidget::item:selected { background-color: #2e4050; color: #88c0d0; border: none; font-weight: bold; }
QListWidget::item:hover:!selected { background-color: #29303d; color: #eceff4; }

/* Tables, Trees & Headers */
QHeaderView::section {
    background-color: #20252f; color: #9aa7bd; font-weight: bold;
    border-bottom: 1px solid #3b4252; border-right: 1px solid #2e3440; padding: 6px 10px;
}
QHeaderView::section:hover { background-color: #2b313d; color: #eceff4; }
QTableCornerButton::section { background-color: #20252f; border-bottom: 1px solid #3b4252; border-right: 1px solid #2e3440; }
QTableView, QTreeView, QListView {
    background-color: #242933; alternate-background-color: #292f3b;
    border: 1px solid #3b4252; border-radius: 9px;
    selection-background-color: #2e4050; selection-color: #eceff4;
}
QTableView::item:selected, QTreeView::item:selected { background-color: #2e4050; color: #eceff4; }

/* GroupBox & Splitters */
QGroupBox {
    border: 1px solid #3b4252; border-radius: 10px; margin-top: 15px; padding: 12px 10px 10px 10px;
    color: #9aa7bd; font-weight: bold;
}
QGroupBox::title { subcontrol-origin: margin; left: 14px; padding: 0 6px; color: #88c0d0; }
QSplitter::handle { background-color: #323947; }
QSplitter::handle:hover { background-color: #88c0d0; }

/* Typography & Elevated Cards */
QLabel#heading, QLabel#secHeroTitle { color: #eceff4; font-size: 17px; font-weight: bold; }
QLabel#kpiValue, QLabel#glanceValue { font-family: "Cascadia Mono", "Consolas", monospace; color: #eceff4; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#glanceTile, QFrame#controlPanelCard,
QFrame#secKpiTile, QFrame#secStatusCard, QFrame#secControlCard, QFrame#secPanelCard,
QFrame#secFilterBar, QFrame#secCategoryBar, QFrame#paSampleCard, QFrame#paFindingCard,
QFrame#paSummaryBanner, QFrame#recoCard, QFrame#tweakRow {
    background-color: #2e3440; border: 1px solid #3d4556; border-top-color: #495367; border-radius: 10px;
}
QFrame#secHeroHeader {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #343b49, stop:1 #2b313d);
    border: 1px solid #434c5e; border-top-color: #535e75; border-radius: 11px;
}
QFrame#controlPanelCard:hover, QFrame#secStatusCard:hover, QFrame#secControlCard:hover,
QFrame#paSampleCard:hover, QFrame#tweakRow:hover, QFrame#secKpiTile[clickable="true"]:hover {
    background-color: #353c4a; border-color: #88c0d0;
}
QFrame#secPendingBar, QFrame#secInfoStrip {
    background-color: #263544; border: 1px solid #4e738f; border-left: 4px solid #88c0d0; border-radius: 9px;
}
QWidget#detailPane {
    background-color: #2e3440; color: #eceff4; border: 1px solid #3d4556; border-radius: 10px; padding: 8px;
}
QLabel#moduleIntro {
    background-color: #2a303c; color: #c0cadb; border: 1px solid #3d4556;
    border-left: 3px solid #88c0d0; border-radius: 8px; padding: 8px 12px;
}
QDialog#commandPalette { background-color: #262c36; border: 1px solid #5e6a82; border-radius: 11px; }
QDialog#commandPalette QLineEdit { background-color: #1f242e; border-bottom: 1px solid #3b4252; padding: 12px 15px; }
QDialog#commandPalette QListWidget { background-color: #262c36; border: none; }

/* Progress, Sliders, Tooltips & Slim Scrollbars */
QProgressBar { background-color: #1d222b; border: 1px solid #353d4d; border-radius: 6px; }
QProgressBar::chunk {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #5e81ac, stop:1 #88c0d0);
    border-radius: 5px;
}
QSlider::groove:horizontal { background: #3b4252; height: 4px; border-radius: 2px; }
QSlider::handle:horizontal { background: #88c0d0; border: 2px solid #1e232b; width: 14px; height: 14px; margin: -6px 0; border-radius: 8px; }
QSlider::sub-page:horizontal { background: #88c0d0; border-radius: 2px; }
QToolTip { background-color: #191d25; color: #eceff4; border: 1px solid #88c0d0; border-radius: 7px; padding: 6px 10px; }
QScrollBar:vertical { width: 7px; }
QScrollBar:horizontal { height: 7px; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal { background: #434c5e; border-radius: 3px; }
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover { background: #88c0d0; }
""",
    "dracula": """
/* =========================================================================
   DRACULA STUDIO PRO — CYBERPUNK DEVELOPER IDE
   ========================================================================= */
QMenuBar, QToolBar {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #181926, stop:1 #12131d);
    border-bottom: 1px solid #393c57;
    padding: 3px 8px;
}
QMenuBar::item:selected { background-color: #342b4d; color: #ff79c6; border-radius: 4px; }
QToolButton { border-radius: 6px; padding: 5px 10px; border: 1px solid transparent; }
QToolButton:hover { background-color: #2a2c3e; border-color: #625d8a; color: #f8f8f2; }
QToolButton:pressed { background-color: #342b4d; }
QToolButton:checked { background-color: #342b4d; color: #bd93f9; border-color: #bd93f9; }
QStatusBar { background-color: #12131d; color: #a4acd1; border-top: 1px solid #393c57; }
QMenu {
    background-color: #212332; border: 1px solid #625d8a; border-radius: 8px; padding: 5px;
}
QMenu::item { padding: 6px 20px 6px 12px; border-radius: 5px; }
QMenu::item:selected { background-color: #342b4d; color: #ff79c6; }
QMenu::separator { height: 1px; background-color: #3b3e57; margin: 4px 8px; }

/* Monospace IDE Typography */
QLabel#heading, QLabel#secHeroTitle, QLabel#secSectionTitle, QLabel#secCardTitle,
QLabel#paSummaryTitle, QLabel#kpiValue, QLabel#glanceValue, QLabel#metric {
    font-family: "Cascadia Mono", "Consolas", "Segoe UI", sans-serif; color: #f8f8f2;
}

/* Neon-Violet IDE Tabs */
QTabWidget::pane {
    border: 1px solid #424563; border-top-color: #54587d; border-radius: 7px; background-color: #191a24;
}
QTabBar::tab {
    font-family: "Cascadia Mono", "Consolas", "Segoe UI", sans-serif;
    background-color: #202230; color: #98a0c7; border: 1px solid #393c57; border-bottom: none;
    border-top-left-radius: 6px; border-top-right-radius: 6px; padding: 7px 14px; margin-right: 3px;
}
QTabBar::tab:selected {
    background-color: #191a24; color: #f8f8f2; font-weight: bold;
    border-top: 3px solid #bd93f9; border-bottom: 1px solid #191a24;
}
QTabBar::tab:hover:!selected { background-color: #2a2c3e; color: #ff79c6; }

/* Cyberpunk Buttons */
QPushButton {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #30334a, stop:1 #252738);
    color: #f8f8f2; border: 1px solid #4b4e6d; border-top-color: #5e6287;
    border-radius: 6px; padding: 6px 14px;
}
QPushButton:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #3c405c, stop:1 #30334a);
    border-color: #bd93f9;
}
QPushButton:pressed { background-color: #1d1f2d; border-color: #ff79c6; }
QPushButton:disabled { background-color: #202230; color: #676d8f; border-color: #32354a; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #9061ff, stop:1 #6e3ef2);
    color: #ffffff; border: 1px solid #ab87ff; font-weight: bold; border-radius: 6px; padding: 6px 16px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #a47dff, stop:1 #8152ff);
    border-color: #ff79c6;
}
QPushButton#dangerButton, QPushButton#_uninstall_btn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #ff6e6e, stop:1 #d94854);
    color: #14151f; border: 1px solid #ff8c8c; font-weight: bold; border-radius: 6px;
}
QPushButton#dangerButton:hover, QPushButton#_uninstall_btn:hover { background-color: #ff8585; }
QPushButton#chip, QPushButton#filterChip {
    background-color: #252736; color: #b6bede; border: 1px solid #4b4e6d; border-radius: 13px; padding: 4px 12px;
}
QPushButton#chip:hover, QPushButton#filterChip:hover { border-color: #ff79c6; color: #f8f8f2; }
QPushButton#chip:checked, QPushButton#filterChip:checked {
    background-color: #7c4dff; color: #ffffff; border-color: #bd93f9; font-weight: bold;
}
QPushButton#toolCardHeader {
    font-family: "Cascadia Mono", "Consolas", sans-serif;
    background-color: #252736; color: #f8f8f2; border: 1px solid #4b4e6d; border-radius: 7px; padding: 8px 13px;
}
QPushButton#toolCardHeader:hover { border-color: #bd93f9; background-color: #2f3247; }
QPushButton#sidebarGroupHeader {
    font-family: "Cascadia Mono", "Consolas", sans-serif;
    color: #bd93f9; font-size: 10px; font-weight: bold; padding: 10px 12px 4px 12px;
}
QPushButton#sidebarGroupHeader:hover { color: #ff79c6; }

/* Neon-Pink Focus Inputs */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #13141f; color: #f8f8f2; border: 1px solid #44475a; border-radius: 6px; padding: 5px 10px;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:hover, QSpinBox:focus, QDoubleSpinBox:focus {
    border: 1px solid #ff79c6; background-color: #161724;
}
QComboBox QAbstractItemView {
    background-color: #212332; color: #f8f8f2; border: 1px solid #625d8a; border-radius: 7px;
    selection-background-color: #342b4d; selection-color: #ff79c6; padding: 4px;
}
QTextEdit, QPlainTextEdit {
    background-color: #13141f; color: #f8f8f2; border: 1px solid #44475a; border-radius: 6px;
}
QCheckBox::indicator, QRadioButton::indicator {
    background-color: #13141f; border: 1px solid #62668f; border-radius: 4px;
}
QRadioButton::indicator { border-radius: 8px; }
QCheckBox::indicator:hover, QRadioButton::indicator:hover { border-color: #ff79c6; }
QCheckBox::indicator:checked, QRadioButton::indicator:checked { background-color: #bd93f9; border-color: #ff79c6; }

/* Neon-Bar Sidebar & Tables */
QListWidget { background-color: #141520; border-right: 1px solid #3b3e57; padding: 4px 0; }
QListWidget::item { padding: 8px 14px; border-left: 3px solid transparent; color: #b6bede; }
QListWidget::item:selected { background-color: #342b4d; border-left: 3px solid #ff79c6; color: #f8f8f2; font-weight: bold; }
QListWidget::item:hover:!selected { background-color: #222436; color: #f8f8f2; }
QHeaderView::section {
    font-family: "Cascadia Mono", "Consolas", sans-serif;
    background-color: #1d1f2d; color: #bd93f9; font-weight: bold;
    border-bottom: 1px solid #4b4e6d; border-right: 1px solid #2d3045; padding: 6px 9px;
}
QHeaderView::section:hover { background-color: #282b3e; color: #ff79c6; }
QTableCornerButton::section { background-color: #1d1f2d; border-bottom: 1px solid #4b4e6d; border-right: 1px solid #2d3045; }
QTableView, QTreeView, QListView {
    background-color: #191a24; alternate-background-color: #202230;
    border: 1px solid #44475a; border-radius: 7px;
    selection-background-color: #342b4d; selection-color: #f8f8f2;
}
QTableView::item:selected, QTreeView::item:selected { background-color: #342b4d; color: #f8f8f2; }

/* GroupBox, Splitters & Cards */
QGroupBox {
    border: 1px solid #44475a; border-radius: 8px; margin-top: 15px; padding: 12px 10px 10px 10px;
    color: #bd93f9; font-weight: bold;
}
QGroupBox::title {
    font-family: "Cascadia Mono", "Consolas", sans-serif;
    subcontrol-origin: margin; left: 12px; padding: 0 6px; color: #ff79c6;
}
QSplitter::handle { background-color: #3b3e57; }
QSplitter::handle:hover { background-color: #ff79c6; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#glanceTile, QFrame#controlPanelCard,
QFrame#secKpiTile, QFrame#secStatusCard, QFrame#secControlCard, QFrame#secPanelCard,
QFrame#secFilterBar, QFrame#secCategoryBar, QFrame#paSampleCard, QFrame#paFindingCard,
QFrame#paSummaryBanner, QFrame#recoCard, QFrame#tweakRow {
    background-color: #252736; border: 1px solid #4b4e6d; border-top-color: #5c6085; border-radius: 8px;
}
QFrame#secHeroHeader {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #2d2f45, stop:1 #222433);
    border: 1px solid #595d82; border-top-color: #bd93f9; border-radius: 9px;
}
QFrame#controlPanelCard:hover, QFrame#secStatusCard:hover, QFrame#secControlCard:hover,
QFrame#paSampleCard:hover, QFrame#tweakRow:hover, QFrame#secKpiTile[clickable="true"]:hover {
    background-color: #2e3147; border-color: #bd93f9;
}
QFrame#secPendingBar, QFrame#secInfoStrip {
    background-color: #2b2442; border: 1px solid #7c4dff; border-left: 4px solid #ff79c6; border-radius: 8px;
}
QWidget#detailPane {
    background-color: #252736; color: #f8f8f2; border: 1px solid #4b4e6d; border-radius: 8px; padding: 8px;
}
QLabel#moduleIntro {
    background-color: #212332; color: #b6bede; border: 1px solid #44475a;
    border-left: 3px solid #bd93f9; border-radius: 7px; padding: 8px 12px;
}
QDialog#commandPalette { background-color: #1f2130; border: 1px solid #bd93f9; border-radius: 9px; }
QDialog#commandPalette QLineEdit { background-color: #14151f; border-bottom: 1px solid #4b4e6d; padding: 12px 15px; }
QDialog#commandPalette QListWidget { background-color: #1f2130; border: none; }

/* Synthwave Progress, Sliders, Tooltips & Scrollbars */
QProgressBar { background-color: #13141f; border: 1px solid #3b3e57; border-radius: 5px; }
QProgressBar::chunk {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #bd93f9, stop:1 #ff79c6);
    border-radius: 4px;
}
QSlider::groove:horizontal { background: #3b3e57; height: 4px; border-radius: 2px; }
QSlider::handle:horizontal { background: #ff79c6; border: 2px solid #14151f; width: 14px; height: 14px; margin: -6px 0; border-radius: 7px; }
QSlider::sub-page:horizontal { background: #bd93f9; border-radius: 2px; }
QToolTip { background-color: #12131d; color: #f8f8f2; border: 1px solid #ff79c6; border-radius: 6px; padding: 6px 10px; }
QScrollBar:vertical { width: 8px; }
QScrollBar:horizontal { height: 8px; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal { background: #4b4e6d; border-radius: 4px; }
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover { background: #bd93f9; }
""",
    "catppuccin": """
/* =========================================================================
   CATPPUCCIN COZY PLUSH — macOS / ARC TACTILE SOFTNESS
   ========================================================================= */
QWidget { font-family: "Segoe UI Variable", "Calibri", "Segoe UI", sans-serif; }
QMenuBar, QToolBar {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #181826, stop:1 #13131f);
    border-bottom: 1px solid #2b2c3d;
    padding: 4px 10px;
}
QMenuBar::item:selected { background-color: #27324a; color: #89b4fa; border-radius: 8px; }
QToolButton { border-radius: 9px; padding: 5px 11px; border: 1px solid transparent; }
QToolButton:hover { background-color: #26273a; border-color: #45475a; color: #cdd6f4; }
QToolButton:pressed { background-color: #313244; }
QToolButton:checked { background-color: #27324a; color: #89b4fa; border-color: #585b70; }
QStatusBar { background-color: #13131f; color: #a6adc8; border-top: 1px solid #2b2c3d; }
QMenu {
    background-color: #1e1e2e; border: 1px solid #45475a; border-radius: 12px; padding: 6px;
}
QMenu::item { padding: 6px 20px 6px 12px; border-radius: 8px; }
QMenu::item:selected { background-color: #27324a; color: #89b4fa; }
QMenu::separator { height: 1px; background-color: #313244; margin: 5px 10px; }

/* Plush Tactile Buttons */
QPushButton {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #2b2c40, stop:1 #222334);
    color: #cdd6f4; border: 1px solid #45475a; border-top-color: #52556b;
    border-radius: 11px; padding: 6px 16px;
}
QPushButton:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #36384f, stop:1 #2c2d40);
    border-color: #6c7086;
}
QPushButton:pressed { background-color: #1b1b29; border-color: #89b4fa; }
QPushButton:disabled { background-color: #1c1c2b; color: #6c7086; border-color: #2c2d3e; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #9cc2fc, stop:1 #7aa6f5);
    color: #11111b; border: none; font-weight: bold; border-radius: 11px; padding: 6px 17px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #b0d0fd, stop:1 #89b4fa);
    color: #11111b;
}
QPushButton#dangerButton, QPushButton#_uninstall_btn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #f59bb4, stop:1 #e57696);
    color: #11111b; border: none; font-weight: bold; border-radius: 11px;
}
QPushButton#dangerButton:hover, QPushButton#_uninstall_btn:hover { background-color: #f7afc3; }
QPushButton#chip, QPushButton#filterChip {
    background-color: #242537; color: #a6adc8; border: 1px solid #45475a; border-radius: 15px; padding: 5px 14px;
}
QPushButton#chip:hover, QPushButton#filterChip:hover { background-color: #313244; color: #cdd6f4; border-color: #89b4fa; }
QPushButton#chip:checked, QPushButton#filterChip:checked {
    background-color: #89b4fa; color: #11111b; border-color: #89b4fa; font-weight: bold;
}
QPushButton#toolCardHeader {
    background-color: #1e1e2e; color: #cdd6f4; border: 1px solid #3b3d52; border-radius: 11px; padding: 8px 14px;
}
QPushButton#toolCardHeader:hover { background-color: #28293d; border-color: #cba6f7; }
QPushButton#sidebarGroupHeader { color: #9399b2; font-size: 10px; font-weight: bold; padding: 10px 14px 4px 14px; }
QPushButton#sidebarGroupHeader:hover { color: #cba6f7; }

/* Soft Inputs */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #13131f; color: #cdd6f4; border: 1px solid #3b3d52;
    border-radius: 10px; padding: 5px 12px;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:hover, QSpinBox:focus, QDoubleSpinBox:focus {
    border: 1px solid #89b4fa; background-color: #161624;
}
QComboBox QAbstractItemView {
    background-color: #1e1e2e; color: #cdd6f4; border: 1px solid #45475a; border-radius: 10px;
    selection-background-color: #27324a; selection-color: #89b4fa; padding: 5px;
}
QTextEdit, QPlainTextEdit {
    background-color: #13131f; color: #cdd6f4; border: 1px solid #3b3d52; border-radius: 10px;
}
QCheckBox::indicator, QRadioButton::indicator {
    background-color: #13131f; border: 1px solid #585b70; border-radius: 5px;
}
QRadioButton::indicator { border-radius: 8px; }
QCheckBox::indicator:hover, QRadioButton::indicator:hover { border-color: #cba6f7; }
QCheckBox::indicator:checked, QRadioButton::indicator:checked { background-color: #89b4fa; border-color: #89b4fa; }

/* Arc-Style Floating Pill Tabs */
QTabWidget::pane {
    border: 1px solid #313244; border-top-color: #3f4157; border-radius: 13px; background-color: #181825;
}
QTabBar::tab {
    background: transparent; color: #a6adc8; border: none; border-radius: 10px;
    padding: 7px 15px; margin: 3px 4px;
}
QTabBar::tab:selected { background-color: #313244; color: #89b4fa; font-weight: bold; border: none; }
QTabBar::tab:hover:!selected { background-color: #252638; color: #cdd6f4; }

/* Plush Pill Sidebar & Tables */
QListWidget { background-color: #13131f; border-right: 1px solid #2b2c3d; padding: 6px 4px; }
QListWidget::item { padding: 8px 14px; margin: 2px 8px; border: none; border-radius: 11px; color: #a6adc8; }
QListWidget::item:selected { background-color: #27324a; color: #89b4fa; border: none; font-weight: bold; }
QListWidget::item:hover:!selected { background-color: #212233; color: #cdd6f4; }
QHeaderView::section {
    background-color: #181825; color: #a6adc8; font-weight: bold;
    border-bottom: 1px solid #313244; border-right: 1px solid #262738; padding: 6px 11px;
}
QHeaderView::section:hover { background-color: #232436; color: #cdd6f4; }
QTableCornerButton::section { background-color: #181825; border-bottom: 1px solid #313244; border-right: 1px solid #262738; }
QTableView, QTreeView, QListView {
    background-color: #181825; alternate-background-color: #1e1e2e;
    border: 1px solid #313244; border-radius: 11px;
    selection-background-color: #27324a; selection-color: #cdd6f4;
}
QTableView::item:selected, QTreeView::item:selected { background-color: #27324a; color: #cdd6f4; }

/* Plush Cards, GroupBox & Spotlight Palette */
QGroupBox {
    border: 1px solid #383a4f; border-radius: 12px; margin-top: 15px; padding: 12px 10px 10px 10px;
    color: #cba6f7; font-weight: bold;
}
QGroupBox::title { subcontrol-origin: margin; left: 14px; padding: 0 7px; color: #cba6f7; }
QSplitter::handle { background-color: #2b2c3d; }
QSplitter::handle:hover { background-color: #cba6f7; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#glanceTile, QFrame#controlPanelCard,
QFrame#secKpiTile, QFrame#secStatusCard, QFrame#secControlCard, QFrame#secPanelCard,
QFrame#secFilterBar, QFrame#secCategoryBar, QFrame#paSampleCard, QFrame#paFindingCard,
QFrame#paSummaryBanner, QFrame#recoCard, QFrame#tweakRow {
    background-color: #1e1e2e; border: 1px solid #383a4f; border-top-color: #45475a; border-radius: 12px;
}
QFrame#secHeroHeader {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #26273c, stop:1 #1c1c2c);
    border: 1px solid #45475a; border-radius: 14px;
}
QFrame#controlPanelCard:hover, QFrame#secStatusCard:hover, QFrame#secControlCard:hover,
QFrame#paSampleCard:hover, QFrame#tweakRow:hover, QFrame#secKpiTile[clickable="true"]:hover {
    background-color: #26273c; border-color: #89b4fa;
}
QFrame#secPendingBar, QFrame#secInfoStrip {
    background-color: #212a40; border: 1px solid #5370a6; border-left: 4px solid #89b4fa; border-radius: 11px;
}
QWidget#detailPane {
    background-color: #1e1e2e; color: #cdd6f4; border: 1px solid #383a4f; border-radius: 12px; padding: 8px;
}
QLabel#moduleIntro {
    background-color: #1e1e2e; color: #a6adc8; border: 1px solid #383a4f;
    border-left: 3px solid #cba6f7; border-radius: 10px; padding: 8px 13px;
}
QDialog#commandPalette { background-color: #1c1c2c; border: 1px solid #585b70; border-radius: 14px; }
QDialog#commandPalette QLineEdit { background-color: #141420; border-bottom: 1px solid #313244; padding: 12px 16px; }
QDialog#commandPalette QListWidget { background-color: #1c1c2c; border: none; }

/* Cozy Progress, Sliders, Tooltips & Scrollbars */
QProgressBar { background-color: #13131f; border: 1px solid #313244; border-radius: 7px; }
QProgressBar::chunk {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #89b4fa, stop:1 #cba6f7);
    border-radius: 6px;
}
QSlider::groove:horizontal { background: #313244; height: 5px; border-radius: 3px; }
QSlider::handle:horizontal { background: #cba6f7; border: 2px solid #141420; width: 15px; height: 15px; margin: -6px 0; border-radius: 8px; }
QSlider::sub-page:horizontal { background: #89b4fa; border-radius: 3px; }
QToolTip { background-color: #11111b; color: #cdd6f4; border: 1px solid #cba6f7; border-radius: 10px; padding: 6px 11px; }
QScrollBar:vertical { width: 8px; }
QScrollBar:horizontal { height: 8px; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal { background: #45475a; border-radius: 4px; }
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover { background: #89b4fa; }
""",
    "tokyo_night": """
/* =========================================================================
   TOKYO CYBER INSTRUMENT — ARCHITECTURAL PRECISION HARDWARE UI
   ========================================================================= */
QWidget { font-family: "Bahnschrift", "Segoe UI", sans-serif; }
QMenuBar, QToolBar {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #141621, stop:1 #0f1018);
    border-bottom: 1px solid #292e42;
    padding: 3px 8px;
}
QMenuBar::item:selected { background-color: #232c4a; color: #7dcfff; }
QToolButton { border-radius: 3px; padding: 4px 10px; border: 1px solid transparent; }
QToolButton:hover { background-color: #1f2335; border-color: #3b4261; color: #7dcfff; }
QToolButton:pressed { background-color: #232c4a; }
QToolButton:checked { background-color: #232c4a; color: #7dcfff; border-color: #7aa2f7; }
QStatusBar { background-color: #0f1018; color: #7884ad; border-top: 1px solid #292e42; }
QMenu {
    background-color: #1a1b26; border: 1px solid #414868; border-radius: 3px; padding: 4px;
}
QMenu::item { padding: 5px 18px 5px 10px; border-radius: 2px; }
QMenu::item:selected { background-color: #232c4a; color: #7dcfff; }
QMenu::separator { height: 1px; background-color: #292e42; margin: 4px 6px; }

/* Razor-Sharp Instrument Buttons */
QPushButton {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #24283b, stop:1 #1b1e2e);
    color: #c0caf5; border: 1px solid #3b4261; border-top-color: #4b547a;
    border-radius: 3px; padding: 5px 14px;
}
QPushButton:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #2d334c, stop:1 #23273b);
    border-color: #7aa2f7; color: #ffffff;
}
QPushButton:pressed { background-color: #15161e; border-color: #7dcfff; }
QPushButton:disabled { background-color: #171822; color: #565f89; border-color: #24283b; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #89b0ff, stop:1 #648ef0);
    color: #0f1018; border: 1px solid #7dcfff; font-weight: bold; border-radius: 3px; padding: 5px 16px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #9ec0ff, stop:1 #7aa2f7);
    color: #0f1018;
}
QPushButton#dangerButton, QPushButton#_uninstall_btn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #f7768e, stop:1 #d9526c);
    color: #0f1018; border: 1px solid #ff94a8; font-weight: bold; border-radius: 3px;
}
QPushButton#dangerButton:hover, QPushButton#_uninstall_btn:hover { background-color: #ff8ca1; }
QPushButton#chip, QPushButton#filterChip {
    background-color: #1a1b26; color: #9aa5ce; border: 1px solid #3b4261; border-radius: 3px; padding: 4px 11px;
}
QPushButton#chip:hover, QPushButton#filterChip:hover { border-color: #7dcfff; color: #c0caf5; }
QPushButton#chip:checked, QPushButton#filterChip:checked {
    background-color: #7aa2f7; color: #0f1018; border-color: #7dcfff; font-weight: bold;
}
QPushButton#toolCardHeader {
    background-color: #1a1b26; color: #c0caf5; border: 1px solid #3b4261; border-radius: 3px; padding: 7px 12px;
}
QPushButton#toolCardHeader:hover { border-color: #7dcfff; background-color: #222638; }
QPushButton#sidebarGroupHeader { color: #7aa2f7; font-size: 10px; font-weight: bold; padding: 10px 12px 4px 12px; }
QPushButton#sidebarGroupHeader:hover { color: #7dcfff; }

/* Precision Inputs */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit, QPlainTextEdit {
    background-color: #101119; color: #c0caf5; border: 1px solid #2e344d; border-radius: 3px; padding: 5px 9px;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:hover, QSpinBox:focus, QDoubleSpinBox:focus {
    border: 1px solid #7dcfff; background-color: #131520;
}
QComboBox QAbstractItemView {
    background-color: #1a1b26; color: #c0caf5; border: 1px solid #414868; border-radius: 3px;
    selection-background-color: #232c4a; selection-color: #7dcfff; padding: 3px;
}
QCheckBox::indicator, QRadioButton::indicator {
    background-color: #101119; border: 1px solid #4b547a; border-radius: 2px;
}
QRadioButton::indicator { border-radius: 8px; }
QCheckBox::indicator:hover, QRadioButton::indicator:hover { border-color: #7dcfff; }
QCheckBox::indicator:checked, QRadioButton::indicator:checked { background-color: #7aa2f7; border-color: #7dcfff; }

/* Precision Instrument Tabs & Sidebar */
QTabWidget::pane { border: 1px solid #2e344d; border-top-color: #3b4261; border-radius: 3px; background-color: #15161e; }
QTabBar::tab {
    background-color: #161722; color: #7884ad; border: 1px solid #292e42; border-bottom: none;
    border-top-left-radius: 3px; border-top-right-radius: 3px; padding: 6px 14px; margin-right: 2px;
}
QTabBar::tab:selected {
    background-color: #24283b; color: #7dcfff; font-weight: bold;
    border-top: 2px solid #7dcfff; border-bottom: 1px solid #24283b;
}
QTabBar::tab:hover:!selected { background-color: #1d2030; color: #c0caf5; }
QListWidget { background-color: #101119; border-right: 1px solid #262b40; padding: 4px 0; }
QListWidget::item { padding: 8px 14px; border-left: 3px solid transparent; color: #9aa5ce; }
QListWidget::item:selected { background-color: #232c4a; border-left: 3px solid #7dcfff; color: #ffffff; font-weight: bold; }
QListWidget::item:hover:!selected { background-color: #191b29; color: #c0caf5; }

/* Technical Tables & Headers */
QHeaderView::section {
    background-color: #161722; color: #7aa2f7; font-weight: bold;
    border-bottom: 1px solid #3b4261; border-right: 1px solid #24283b; padding: 5px 9px;
}
QHeaderView::section:hover { background-color: #212538; color: #7dcfff; }
QTableCornerButton::section { background-color: #161722; border-bottom: 1px solid #3b4261; border-right: 1px solid #24283b; }
QTableView, QTreeView, QListView {
    background-color: #15161e; alternate-background-color: #1a1b26;
    border: 1px solid #2e344d; border-radius: 3px;
    selection-background-color: #232c4a; selection-color: #7dcfff;
}
QTableView::item:selected, QTreeView::item:selected { background-color: #232c4a; color: #ffffff; }

/* Architectural GroupBox, Cards & Command Palette */
QGroupBox {
    border: 1px solid #2e344d; border-radius: 4px; margin-top: 14px; padding: 11px 9px 9px 9px;
    color: #7aa2f7; font-weight: bold;
}
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 5px; color: #7dcfff; }
QSplitter::handle { background-color: #262b40; }
QSplitter::handle:hover { background-color: #7dcfff; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#glanceTile, QFrame#controlPanelCard,
QFrame#secKpiTile, QFrame#secStatusCard, QFrame#secControlCard, QFrame#secPanelCard,
QFrame#secFilterBar, QFrame#secCategoryBar, QFrame#paSampleCard, QFrame#paFindingCard,
QFrame#paSummaryBanner, QFrame#recoCard, QFrame#tweakRow {
    background-color: #1a1b26; border: 1px solid #2f354d; border-top-color: #3d4563; border-radius: 4px;
}
QFrame#secHeroHeader {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #202333, stop:1 #171822);
    border: 1px solid #3b4261; border-top: 2px solid #7aa2f7; border-radius: 4px;
}
QFrame#controlPanelCard:hover, QFrame#secStatusCard:hover, QFrame#secControlCard:hover,
QFrame#paSampleCard:hover, QFrame#tweakRow:hover, QFrame#secKpiTile[clickable="true"]:hover {
    background-color: #212536; border-color: #7dcfff;
}
QFrame#secPendingBar, QFrame#secInfoStrip {
    background-color: #1c243d; border: 1px solid #4b6cb7; border-left: 4px solid #7dcfff; border-radius: 4px;
}
QWidget#detailPane {
    background-color: #1a1b26; color: #c0caf5; border: 1px solid #2f354d; border-radius: 4px; padding: 7px;
}
QLabel#moduleIntro {
    background-color: #181924; color: #9aa5ce; border: 1px solid #2e344d;
    border-left: 3px solid #7dcfff; border-radius: 3px; padding: 7px 11px;
}
QDialog#commandPalette { background-color: #161722; border: 1px solid #7aa2f7; border-radius: 4px; }
QDialog#commandPalette QLineEdit { background-color: #101119; border-bottom: 1px solid #3b4261; padding: 11px 14px; }
QDialog#commandPalette QListWidget { background-color: #161722; border: none; }

/* Precision Progress, Sliders, Tooltips & Razor Scrollbars */
QProgressBar { background-color: #101119; border: 1px solid #292e42; border-radius: 2px; }
QProgressBar::chunk {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #7aa2f7, stop:1 #7dcfff);
    border-radius: 2px;
}
QSlider::groove:horizontal { background: #292e42; height: 3px; border-radius: 1px; }
QSlider::handle:horizontal { background: #7dcfff; border: 1px solid #0f1018; width: 12px; height: 14px; margin: -6px 0; border-radius: 2px; }
QSlider::sub-page:horizontal { background: #7aa2f7; border-radius: 1px; }
QToolTip { background-color: #0f1018; color: #c0caf5; border: 1px solid #7dcfff; border-radius: 3px; padding: 5px 9px; }
QScrollBar:vertical { width: 6px; }
QScrollBar:horizontal { height: 6px; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal { background: #3b4261; border-radius: 2px; }
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover { background: #7dcfff; }
""",
    "solarized_light": """
/* =========================================================================
   WARM PARCHMENT EDITORIAL — OXFORD BOOK & ARCHIVAL PAPER (ZERO GLARE)
   ========================================================================= */
QMenuBar, QToolBar {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #ebe3ca, stop:1 #e1d7ba);
    border-bottom: 1px solid #c9bc9a;
    padding: 3px 9px;
}
QMenuBar::item:selected { background-color: #dde8ef; color: #196ca8; border-radius: 4px; }
QToolButton { border-radius: 5px; padding: 4px 10px; border: 1px solid transparent; color: #26353a; }
QToolButton:hover { background-color: #dfd4b6; border-color: #bfb291; }
QToolButton:pressed { background-color: #d4c8a7; }
QToolButton:checked { background-color: #dde8ef; color: #196ca8; border-color: #8bb4d1; }
QStatusBar { background-color: #dfd5b7; color: #4a5e65; border-top: 1px solid #c9bc9a; }
QMenu {
    background-color: #f7f1df; border: 1px solid #b8aa87; border-bottom-color: #9e906e;
    border-radius: 6px; padding: 5px;
}
QMenu::item { padding: 6px 20px 6px 12px; border-radius: 4px; }
QMenu::item:selected { background-color: #dde8ef; color: #196ca8; }
QMenu::separator { height: 1px; background-color: #d4c8a7; margin: 4px 8px; }

/* Editorial Serif Headings & Numerals */
QLabel#heading, QLabel#secHeroTitle, QLabel#secSectionTitle, QLabel#secCardTitle,
QLabel#paSummaryTitle, QLabel#emptyTitle {
    font-family: "Georgia", "Cambria", "Segoe UI", serif; color: #26353a;
}
QLabel#kpiValue, QLabel#glanceValue, QLabel#metric {
    font-family: "Georgia", "Cambria", serif; color: #26353a;
}

/* Book-Index Tabs */
QTabWidget::pane {
    border: 1px solid #c9bc9a; border-bottom-color: #b5a682; border-radius: 6px; background-color: #f7f1df;
}
QTabBar::tab {
    background-color: #e4dabf; color: #52666d; border: 1px solid #c9bc9a; border-bottom: none;
    border-top-left-radius: 5px; border-top-right-radius: 5px; padding: 8px 16px; margin-right: 3px;
}
QTabBar::tab:selected {
    background-color: #f7f1df; color: #26353a; font-weight: bold;
    border-top: 2px solid #a65d00; border-bottom: 1px solid #f7f1df;
}
QTabBar::tab:hover:!selected { background-color: #ede4cc; color: #26353a; }

/* Archival Paper Tactile Buttons */
QPushButton {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #faf5e6, stop:1 #efe7d0);
    border: 1px solid #bfb291; border-bottom-color: #a69876;
    color: #26353a; border-radius: 6px; padding: 6px 14px;
}
QPushButton:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #f3ebd6, stop:1 #e5dbb9);
    border-color: #9c8d6b;
}
QPushButton:pressed { background-color: #dcd1b2; border-top-color: #8f805e; }
QPushButton:disabled { background-color: #e6dec4; color: #8c8269; border-color: #d4c8a7; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #2279b8, stop:1 #165e94);
    color: #faf6eb; border: 1px solid #125382; border-bottom-color: #0d3e63;
    border-radius: 6px; font-weight: bold; padding: 6px 16px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #1d6da6, stop:1 #12507f);
}
QPushButton#dangerButton, QPushButton#_uninstall_btn {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #c92d2e, stop:1 #a31d1e);
    color: #faf6eb; border: 1px solid #8a1718; font-weight: bold; border-radius: 6px;
}
QPushButton#dangerButton:hover, QPushButton#_uninstall_btn:hover { background-color: #b02122; }
QPushButton#chip, QPushButton#filterChip {
    background-color: #f7f1df; color: #3c4f56; border: 1px solid #bfb291; border-radius: 14px; padding: 4px 12px;
}
QPushButton#chip:hover, QPushButton#filterChip:hover { background-color: #ebe2ca; border-color: #a65d00; }
QPushButton#chip:checked, QPushButton#filterChip:checked {
    background-color: #196ca8; color: #faf6eb; border-color: #125382; font-weight: bold;
}
QPushButton#toolCardHeader {
    font-family: "Georgia", "Cambria", serif;
    background-color: #f7f1df; color: #26353a; border: 1px solid #c9bc9a; border-radius: 6px; padding: 8px 13px;
}
QPushButton#toolCardHeader:hover { background-color: #ede4cc; border-color: #a65d00; }
QPushButton#sidebarGroupHeader {
    font-family: "Georgia", "Cambria", serif;
    color: #6b5d44; font-size: 10px; font-weight: bold; padding: 10px 12px 4px 12px;
}
QPushButton#sidebarGroupHeader:hover { color: #a65d00; }

/* Warm Cream Inputs */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #faf5e6; color: #26353a; border: 1px solid #bfb291; border-top-color: #ad9f7c;
    border-radius: 6px; padding: 5px 10px;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:hover, QSpinBox:focus, QDoubleSpinBox:focus {
    border: 1px solid #a65d00; background-color: #fcf8ec;
}
QComboBox QAbstractItemView {
    background-color: #f7f1df; color: #26353a; border: 1px solid #b8aa87; border-radius: 6px;
    selection-background-color: #dde8ef; selection-color: #196ca8; padding: 4px;
}
QTextEdit, QPlainTextEdit {
    background-color: #faf5e6; color: #26353a; border: 1px solid #bfb291; border-radius: 6px;
}
QCheckBox::indicator, QRadioButton::indicator {
    background-color: #faf5e6; border: 1px solid #9e906e; border-radius: 3px;
}
QRadioButton::indicator { border-radius: 8px; }
QCheckBox::indicator:hover, QRadioButton::indicator:hover { border-color: #a65d00; }
QCheckBox::indicator:checked, QRadioButton::indicator:checked { background-color: #196ca8; border-color: #125382; }

/* Editorial Bookmark Sidebar & Tables */
QListWidget { background-color: #e6dec4; border-right: 1px solid #c9bc9a; padding: 5px 3px; }
QListWidget::item { padding: 8px 13px; margin: 2px 6px; border-radius: 5px; color: #364950; }
QListWidget::item:selected { background-color: #dde8ef; border-left: 3px solid #a65d00; color: #196ca8; font-weight: bold; }
QListWidget::item:hover:!selected { background-color: #dcd1b2; color: #26353a; }
QHeaderView::section {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #ebe3ca, stop:1 #e1d7ba);
    color: #4a5e65; font-weight: bold;
    border-bottom: 1px solid #c9bc9a; border-right: 1px solid #d4c8a7; padding: 6px 9px;
}
QHeaderView::section:hover { background-color: #dcd1b2; color: #26353a; }
QTableCornerButton::section { background-color: #e6dec4; border-bottom: 1px solid #c9bc9a; border-right: 1px solid #d4c8a7; }
QTableView, QTreeView, QListView {
    background-color: #f7f1df; alternate-background-color: #efe7d0;
    border: 1px solid #c9bc9a; border-radius: 6px;
    selection-background-color: #dde8ef; selection-color: #125382;
}
QTableView::item:selected, QTreeView::item:selected { background-color: #dde8ef; color: #125382; }

/* Archival Cards, GroupBox & Command Palette */
QGroupBox {
    border: 1px solid #c9bc9a; border-radius: 7px; margin-top: 15px; padding: 12px 10px 10px 10px;
    color: #52666d; font-weight: bold;
}
QGroupBox::title {
    font-family: "Georgia", "Cambria", serif;
    subcontrol-origin: margin; left: 12px; padding: 0 6px; color: #8c5400;
}
QSplitter::handle { background-color: #c9bc9a; }
QSplitter::handle:hover { background-color: #a65d00; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#glanceTile, QFrame#controlPanelCard,
QFrame#secKpiTile, QFrame#secStatusCard, QFrame#secControlCard, QFrame#secPanelCard,
QFrame#secFilterBar, QFrame#secCategoryBar, QFrame#paSampleCard, QFrame#paFindingCard,
QFrame#paSummaryBanner, QFrame#recoCard, QFrame#tweakRow {
    background-color: #f7f1df; border: 1px solid #c9bc9a; border-bottom-color: #b5a682; border-radius: 6px;
}
QFrame#secHeroHeader {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #faf5e6, stop:1 #f2ead4);
    border: 1px solid #c9bc9a; border-bottom-color: #b5a682; border-radius: 7px;
}
QFrame#controlPanelCard:hover, QFrame#secStatusCard:hover, QFrame#secControlCard:hover,
QFrame#paSampleCard:hover, QFrame#tweakRow:hover, QFrame#secKpiTile[clickable="true"]:hover {
    background-color: #f2ead4; border-color: #a65d00;
}
QFrame#secPendingBar, QFrame#secInfoStrip {
    background-color: #dde8ef; border: 1px solid #8bb4d1; border-left: 4px solid #196ca8; border-radius: 6px;
}
QWidget#detailPane {
    background-color: #f7f1df; color: #26353a; border: 1px solid #c9bc9a; border-radius: 6px; padding: 8px;
}
QLabel#moduleIntro {
    background-color: #f7f1df; color: #465a61; border: 1px solid #c9bc9a;
    border-left: 3px solid #a65d00; border-radius: 6px; padding: 8px 12px;
}
QDialog#commandPalette { background-color: #f7f1df; border: 1px solid #a69876; border-radius: 8px; }
QDialog#commandPalette QLineEdit { background-color: #faf5e6; border-bottom: 1px solid #c9bc9a; padding: 11px 15px; }
QDialog#commandPalette QListWidget { background-color: #f7f1df; border: none; }

/* Warm Amber Progress, Sliders, Tooltips & Scrollbars */
QProgressBar { background-color: #e2d7b9; border: 1px solid #c9bc9a; border-radius: 5px; }
QProgressBar::chunk {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #a65d00, stop:1 #c97a16);
    border-radius: 4px;
}
QSlider::groove:horizontal { background: #c9bc9a; height: 4px; border-radius: 2px; }
QSlider::handle:horizontal { background: #a65d00; border: 2px solid #f7f1df; width: 14px; height: 14px; margin: -6px 0; border-radius: 7px; }
QSlider::sub-page:horizontal { background: #196ca8; border-radius: 2px; }
QToolTip { background-color: #26353a; color: #f7f1df; border: 1px solid #a65d00; border-radius: 6px; padding: 6px 10px; }
QScrollBar:vertical { width: 9px; }
QScrollBar:horizontal { height: 9px; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal { background: #bfb291; border-radius: 4px; }
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover { background: #a65d00; }
""",
}


def is_light_theme(theme: str) -> bool:
    if theme == "light":
        return True
    spec = CURATED_THEMES.get(theme)
    return spec is not None and spec.base == "light"


def palettes(theme: str) -> Tuple[Dict[str, str], Dict[str, str], str, List[str]]:
    """Return `(semantic, chrome, pane_bg, chart_series)` for a curated theme."""
    s = CURATED_THEMES[theme]
    sem = {
        "success": s.success,
        "warning": s.warning,
        "error": s.error,
        "info": s.info,
        "match": s.match,
    }
    chr_p = {
        "surface": s.surface,
        "surface_selected": s.accent_tint,
        "surface_inactive": s.elevated,
        "outline": s.border,
        "text": s.text,
        "text_muted": s.muted,
        "overlay_surface": "#23211e" if s.base == "light" else s.bg,
        "overlay_text": "#f7f1df" if s.base == "light" else s.text,
        "overlay_text_muted": "#b8aa87" if s.base == "light" else s.muted,
        "notice_border": s.warning if s.base == "light" else s.border_strong,
    }
    return sem, chr_p, s.bg, list(s.chart_series)


def _dark_token_map(s: CuratedThemeSpec) -> Dict[str, str]:
    return {
        "#0d1117": s.bg,
        "#12161c": s.bg,
        "#141920": s.surface,
        "#161b22": s.surface,
        "#1c2128": s.elevated,
        "#1f242c": s.elevated,
        "#21262d": s.elevated,
        "#292f38": s.hover,
        "#30363d": s.border,
        "#3b434d": s.border_strong,
        "#484f58": s.border_strong,
        "#6e7681": s.muted,
        "#8b949e": s.muted,
        "#9ea7b3": s.muted,
        "#c9d1d9": s.text,
        "#e6edf3": s.text,
        "#f0f6fc": s.text,
        "#2f81f7": s.accent,
        "#388bfd": s.accent,
        "#1f6feb": s.accent_hover,
        "#0078d4": s.accent,
        "#007acc": s.accent,
        "#0a5a8f": s.accent_hover,
        "#094771": s.accent_tint,
        "#1c2d3e": s.accent_tint,
        "#1c3d6e": s.accent_tint,
        "#264f78": s.accent_tint,
        "#3fb950": s.success,
        "#4ec9b0": s.success,
        "#e3b341": s.warning,
        "#e5c07b": s.warning,
        "#f85149": s.error,
        "#f44747": s.error,
        "#c42b1c": s.error,
        "#58a6ff": s.info,
        "#4fc3f7": s.info,
        "#bc8cff": s.match,
    }


def _light_token_map(s: CuratedThemeSpec) -> Dict[str, str]:
    return {
        "#eae7e0": s.bg,
        "#eeece6": s.bg,
        "#e5e2da": s.elevated,
        "#e1ded6": s.elevated,
        "#dedad1": s.hover,
        "#d7d2c8": s.hover,
        "#dad6cd": s.hover,
        "#f4f2ed": s.surface,
        "#ffffff": s.surface,
        "#cbc6bc": s.border,
        "#d1ccc2": s.border,
        "#d5d0c6": s.border,
        "#bdb7ab": s.border_strong,
        "#9c9589": s.border_strong,
        "#23211e": s.text,
        "#33302b": s.text,
        "#3d3933": s.text,
        "#59544c": s.muted,
        "#635e55": s.muted,
        "#1d5491": s.accent,
        "#194a80": s.accent_hover,
        "#164273": s.accent_hover,
        "#123863": s.accent_hover,
        "#dce6f2": s.accent_tint,
        "#d6e3f0": s.accent_tint,
        "#e3ebf4": s.accent_tint,
        "#176632": s.success,
        "#824e00": s.warning,
        "#b3202a": s.error,
        "#9c1b24": s.error,
    }


def recolour_qss(base_qss: str, theme: str) -> str:
    """Remap colors from `dark.qss`/`light.qss` AND apply the theme's full bespoke UI/typography identity."""
    spec = CURATED_THEMES[theme]
    mapping = _light_token_map(spec) if spec.base == "light" else _dark_token_map(spec)
    remapped = _HEX_RE.sub(lambda m: mapping.get(m.group(0).lower(), m.group(0)), base_qss)
    identity = _THEME_IDENTITY_QSS.get(theme, "")
    return f"{remapped}\n{identity}" if identity else remapped


def apply_customizations(
    qss: str,
    theme: str,
    accent_override: str = "",
    font_scale: int = 100,
    radius_mode: str = "modern",
    density: str = "standard",
    font_family: str = "Theme Default",
    crisp_borders: bool = False,
) -> str:
    """Apply live Theme Studio customizations (accent, font scale, corners, density, font family, crisp borders)."""
    out = qss

    # 1. Custom Accent Override
    if accent_override and accent_override in ACCENT_OVERRIDES:
        _lbl, dark_acc, light_acc = ACCENT_OVERRIDES[accent_override]
        target = light_acc if is_light_theme(theme) else dark_acc
        if target:
            spec = CURATED_THEMES.get(theme)
            accents_to_replace = {
                "#1d5491", "#0969da", "#0860ca", "#2f81f7", "#388bfd", "#0078d4", "#007acc", "#7c4dff",
            }
            if spec is not None:
                accents_to_replace.add(spec.accent.lower())
            out = _HEX_RE.sub(
                lambda m: target if m.group(0).lower() in accents_to_replace else m.group(0),
                out,
            )

    # 2. UI Font Family override (only when user explicitly chooses a family other than Theme Default)
    if font_family and font_family not in ("Theme Default", ""):
        out += f'\nQWidget {{ font-family: "{font_family}", "Segoe UI", sans-serif; }}\n'

    # 3. Global Font Scale (90% / 100% / 110% / 120%)
    scale = max(85, min(130, int(font_scale or 100)))
    if scale != 100:
        def _scale_px(m: re.Match) -> str:
            px = max(9, round(int(m.group(2)) * scale / 100.0))
            return f"{m.group(1)}{px}{m.group(3)}"
        out = _FONT_PX_RE.sub(_scale_px, out)

    # 4. Corner Radius Style (sharp / modern / soft)
    if radius_mode == "sharp":
        def _sharp(m: re.Match) -> str:
            r = int(m.group(2))
            return f"{m.group(1)}{min(2, r)}{m.group(3)}" if r <= 12 else m.group(0)
        out = _RADIUS_PX_RE.sub(_sharp, out)
    elif radius_mode == "soft":
        def _soft(m: re.Match) -> str:
            r = int(m.group(2))
            return f"{m.group(1)}{min(14, r + 4)}{m.group(3)}" if 1 <= r <= 10 else m.group(0)
        out = _RADIUS_PX_RE.sub(_soft, out)

    # 5. UI Density (compact / standard / comfortable)
    if density == "compact":
        def _tight(m: re.Match) -> str:
            v, h = int(m.group(2)), int(m.group(3))
            return f"{m.group(1)}{max(1, v - 2)}px {max(4, h - 3)}px"
        out = _PAD_2_RE.sub(_tight, out)
    elif density == "comfortable":
        def _roomy(m: re.Match) -> str:
            v, h = int(m.group(2)), int(m.group(3))
            return f"{m.group(1)}{min(16, v + 2)}px {min(24, h + 3)}px"
        out = _PAD_2_RE.sub(_roomy, out)

    # 6. Crisp High-Contrast Borders
    if crisp_borders:
        if is_light_theme(theme):
            out = out.replace("#cbc6bc", "#9c9589").replace("#bdb7ab", "#7d766b").replace("#cec2a2", "#9e906e")
        else:
            out = out.replace("#30363d", "#525e6d").replace("#3b434d", "#667486").replace("#4c566a", "#72809b")

    return out
