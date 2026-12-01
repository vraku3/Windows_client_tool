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
/* === NORDIC EDITORIAL — SCANDINAVIAN MINIMALISM === */
QWidget { font-family: "Segoe UI Variable Text", "Segoe UI", sans-serif; }
QMenuBar, QToolBar { background-color: #20252e; border-bottom: 1px solid #343b49; }
QStatusBar { background-color: #1e232b; color: #9aa7bd; border-top: 1px solid #343b49; }
QMenu { background-color: #2b303c; border: 1px solid #4c566a; border-radius: 8px; padding: 5px; }
QMenu::item:selected { background-color: #2e4050; color: #88c0d0; border-radius: 5px; }
QPushButton { background-color: #2e3440; color: #eceff4; border-radius: 7px; padding: 6px 15px; border: 1px solid #434c5e; }
QPushButton:hover { background-color: #3b4252; border-color: #5e6a82; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: #88c0d0; color: #1b2029; border: none; font-weight: bold; border-radius: 7px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover { background-color: #9dd0de; color: #1b2029; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #1e232b; border: 1px solid #3b4252; border-radius: 7px; padding: 5px 10px;
}
QLineEdit:focus, QComboBox:hover { border-color: #88c0d0; }
QTabWidget::pane { border: 1px solid #343b49; border-radius: 10px; background-color: #242933; }
QTabBar::tab {
    background: transparent; color: #9aa7bd; border: none; border-bottom: 2px solid transparent;
    padding: 8px 16px; margin-right: 4px; border-radius: 0px;
}
QTabBar::tab:selected {
    background: transparent; color: #eceff4; font-weight: bold; border-top: none; border-bottom: 2px solid #88c0d0;
}
QTabBar::tab:hover:!selected { background-color: #2e3440; color: #eceff4; border-radius: 6px; }
QListWidget { background-color: #20252e; border-right: 1px solid #343b49; padding: 6px 4px; }
QListWidget::item { padding: 8px 12px; margin: 2px 6px; border: none; border-radius: 7px; }
QListWidget::item:selected { background-color: #2e4050; color: #88c0d0; border: none; font-weight: bold; }
QListWidget::item:hover:!selected { background-color: #2b313d; }
QHeaderView::section { background-color: #20252e; color: #9aa7bd; border-bottom: 1px solid #3b4252; padding: 6px 10px; }
QTableView, QTreeView { background-color: #242933; alternate-background-color: #292f3b; border: 1px solid #3b4252; border-radius: 8px; }
QLabel#kpiValue, QLabel#glanceValue { font-family: "Cascadia Mono", "Consolas", monospace; color: #eceff4; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#secKpiTile, QFrame#secStatusCard, QFrame#paSampleCard, QFrame#secHeroHeader {
    background-color: #2e3440; border-radius: 10px; border: 1px solid #3b4252;
}
QProgressBar { background-color: #1e232b; border-radius: 5px; }
QProgressBar::chunk { background-color: #88c0d0; border-radius: 5px; }
QSlider::handle:horizontal { background: #88c0d0; border-radius: 7px; }
QSlider::sub-page:horizontal { background: #88c0d0; }
QToolTip { background-color: #1b2029; color: #eceff4; border: 1px solid #4c566a; border-radius: 6px; }
QScrollBar:vertical { width: 7px; }
QScrollBar:horizontal { height: 7px; }
""",
    "dracula": """
/* === DRACULA STUDIO PRO — CYBERPUNK IDE === */
QMenuBar, QToolBar { background-color: #14151f; border-bottom: 1px solid #363850; }
QStatusBar { background-color: #14151f; color: #a4acd1; border-top: 1px solid #363850; }
QMenu { background-color: #212332; border: 1px solid #504b6e; border-radius: 7px; padding: 5px; }
QMenu::item:selected { background-color: #342b4d; color: #ff79c6; border-radius: 4px; }
QLabel#heading, QLabel#secHeroTitle, QLabel#secSectionTitle, QLabel#secCardTitle, QLabel#paSummaryTitle, QLabel#kpiValue, QLabel#glanceValue {
    font-family: "Cascadia Mono", "Consolas", "Segoe UI", sans-serif; color: #f8f8f2;
}
QTabWidget::pane { border: 1px solid #3b3e57; border-radius: 7px; background-color: #191a24; }
QTabBar::tab {
    font-family: "Cascadia Mono", "Consolas", "Segoe UI", sans-serif;
    background-color: #212230; color: #98a0c7; border: 1px solid #3b3e57; border-bottom: none;
    border-top-left-radius: 6px; border-top-right-radius: 6px; padding: 7px 14px;
}
QTabBar::tab:selected {
    background-color: #191a24; color: #f8f8f2; border-top: 3px solid #bd93f9; border-bottom: 1px solid #191a24;
}
QPushButton { background-color: #282a3c; color: #f8f8f2; border: 1px solid #4b4e6d; border-radius: 6px; padding: 6px 14px; }
QPushButton:hover { background-color: #343750; border-color: #bd93f9; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: #7c4dff; color: #ffffff; border: 1px solid #9c75ff; font-weight: bold; border-radius: 6px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover { background-color: #936bff; border-color: #bd93f9; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #14151f; border: 1px solid #44475a; border-radius: 6px; padding: 5px 9px;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:hover { border: 1px solid #ff79c6; }
QListWidget { background-color: #161722; border-right: 1px solid #3b3e57; }
QListWidget::item:selected { background-color: #342b4d; border-left: 3px solid #ff79c6; color: #f8f8f2; font-weight: bold; }
QHeaderView::section { background-color: #1e202e; color: #bd93f9; border-bottom: 1px solid #44475a; padding: 6px 9px; }
QTableView, QTreeView, QListView { background-color: #191a24; alternate-background-color: #212330; border: 1px solid #44475a; border-radius: 6px; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#secKpiTile, QFrame#secStatusCard, QFrame#paSampleCard, QFrame#secHeroHeader {
    background-color: #252736; border: 1px solid #4b4e6d; border-radius: 8px;
}
QProgressBar { background-color: #14151f; border-radius: 4px; }
QProgressBar::chunk { background-color: #bd93f9; border-radius: 4px; }
QSlider::handle:horizontal { background: #ff79c6; }
QSlider::sub-page:horizontal { background: #bd93f9; }
QToolTip { background-color: #14151f; color: #f8f8f2; border: 1px solid #bd93f9; border-radius: 6px; }
""",
    "catppuccin": """
/* === CATPPUCCIN COZY PLUSH — macOS / ARC TACTILE === */
QWidget { font-family: "Segoe UI Variable", "Calibri", "Segoe UI", sans-serif; }
QMenuBar, QToolBar { background-color: #141420; border-bottom: 1px solid #2b2c3d; }
QStatusBar { background-color: #141420; color: #a6adc8; border-top: 1px solid #2b2c3d; }
QMenu { background-color: #1e1e2e; border: 1px solid #45475a; border-radius: 10px; padding: 6px; }
QMenu::item:selected { background-color: #27324a; color: #89b4fa; border-radius: 7px; }
QPushButton { background-color: #242537; color: #cdd6f4; border-radius: 10px; padding: 6px 15px; border: 1px solid #45475a; }
QPushButton:hover { background-color: #313244; border-color: #6c7086; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: #89b4fa; color: #11111b; border: none; font-weight: bold; border-radius: 10px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover { background-color: #a3c5fc; color: #11111b; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #141420; border: 1px solid #3b3d52; border-radius: 9px; padding: 5px 11px;
}
QLineEdit:focus, QComboBox:hover { border-color: #89b4fa; }
QTabWidget::pane { border: 1px solid #313244; border-radius: 12px; background-color: #181825; }
QTabBar::tab {
    background: transparent; color: #a6adc8; border: none; border-radius: 9px;
    padding: 7px 14px; margin: 3px 3px;
}
QTabBar::tab:selected { background-color: #313244; color: #89b4fa; font-weight: bold; border: none; }
QTabBar::tab:hover:!selected { background-color: #252638; color: #cdd6f4; }
QListWidget { background-color: #141420; border-right: 1px solid #2b2c3d; padding: 6px 4px; }
QListWidget::item { padding: 8px 13px; margin: 2px 7px; border: none; border-radius: 10px; }
QListWidget::item:selected { background-color: #27324a; color: #89b4fa; border: none; font-weight: bold; }
QListWidget::item:hover:!selected { background-color: #232436; }
QHeaderView::section { background-color: #181825; color: #a6adc8; border-bottom: 1px solid #313244; padding: 6px 10px; }
QTableView, QTreeView { background-color: #181825; alternate-background-color: #1e1e2e; border: 1px solid #313244; border-radius: 10px; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#secKpiTile, QFrame#secStatusCard, QFrame#paSampleCard, QFrame#secHeroHeader {
    background-color: #1e1e2e; border-radius: 12px; border: 1px solid #383a4f;
}
QProgressBar { background-color: #141420; border-radius: 6px; }
QProgressBar::chunk { background-color: #89b4fa; border-radius: 6px; }
QSlider::handle:horizontal { background: #cba6f7; border-radius: 7px; }
QSlider::sub-page:horizontal { background: #89b4fa; }
QToolTip { background-color: #11111b; color: #cdd6f4; border: 1px solid #45475a; border-radius: 8px; }
""",
    "tokyo_night": """
/* === TOKYO CYBER INSTRUMENT — ARCHITECTURAL PRECISION === */
QWidget { font-family: "Bahnschrift", "Segoe UI", sans-serif; }
QMenuBar, QToolBar { background-color: #11121a; border-bottom: 1px solid #262b40; }
QStatusBar { background-color: #11121a; color: #7884ad; border-top: 1px solid #262b40; }
QMenu { background-color: #1a1b26; border: 1px solid #3b4261; border-radius: 3px; padding: 4px; }
QMenu::item:selected { background-color: #232c4a; color: #7dcfff; }
QPushButton { background-color: #1f2335; color: #c0caf5; border-radius: 3px; padding: 5px 13px; border: 1px solid #3b4261; }
QPushButton:hover { background-color: #292e42; border-color: #7aa2f7; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: #7aa2f7; color: #11121a; border: none; font-weight: bold; border-radius: 3px;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover { background-color: #93b4fa; color: #11121a; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit, QPlainTextEdit, QTableView, QTreeView {
    background-color: #11121a; border: 1px solid #292e42; border-radius: 3px;
}
QLineEdit:focus, QComboBox:hover { border-color: #7dcfff; }
QTabWidget::pane { border: 1px solid #292e42; border-radius: 3px; }
QTabBar::tab {
    background-color: #161722; color: #7884ad; border: 1px solid #292e42; border-bottom: none;
    border-top-left-radius: 3px; border-top-right-radius: 3px; padding: 6px 14px;
}
QTabBar::tab:selected {
    background-color: #24283b; color: #7dcfff; border-top: 2px solid #7aa2f7; border-bottom: 1px solid #24283b;
}
QListWidget { background-color: #11121a; border-right: 1px solid #262b40; }
QListWidget::item { padding: 8px 14px; border-left: 3px solid transparent; }
QListWidget::item:selected { background-color: #232c4a; border-left: 3px solid #7dcfff; color: #c0caf5; font-weight: bold; }
QHeaderView::section { background-color: #161722; color: #7aa2f7; border-bottom: 1px solid #292e42; padding: 5px 9px; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#secKpiTile, QFrame#secStatusCard, QFrame#paSampleCard, QFrame#secHeroHeader {
    background-color: #1a1b26; border-radius: 4px; border: 1px solid #2f354d;
}
QProgressBar { background-color: #11121a; border-radius: 2px; }
QProgressBar::chunk { background-color: #7aa2f7; border-radius: 2px; }
QSlider::handle:horizontal { background: #7dcfff; border-radius: 2px; }
QSlider::sub-page:horizontal { background: #7aa2f7; }
QToolTip { background-color: #11121a; color: #c0caf5; border: 1px solid #7aa2f7; border-radius: 3px; }
QScrollBar:vertical { width: 6px; }
QScrollBar:horizontal { height: 6px; }
""",
    "solarized_light": """
/* === WARM PARCHMENT EDITORIAL — OXFORD PAPER BOOK === */
QMenuBar, QToolBar { background-color: #e6dec4; border-bottom: 1px solid #cec2a2; }
QStatusBar { background-color: #e2d8bc; color: #52666d; border-top: 1px solid #cec2a2; }
QMenu { background-color: #f7f1df; border: 1px solid #bfb291; border-radius: 5px; padding: 5px; }
QMenu::item:selected { background-color: #dde8ef; color: #196ca8; border-radius: 4px; }
QLabel#heading, QLabel#secHeroTitle, QLabel#secSectionTitle, QLabel#secCardTitle, QLabel#paSummaryTitle {
    font-family: "Georgia", "Cambria", "Segoe UI", serif;
}
QLabel#kpiValue, QLabel#glanceValue { font-family: "Georgia", "Cambria", serif; color: #26353a; }
QTabWidget::pane { border: 1px solid #cec2a2; border-radius: 5px; background-color: #f7f1df; }
QTabBar::tab {
    background-color: #e4dabf; color: #52666d; border: 1px solid #cec2a2; border-bottom: none;
    border-top-left-radius: 4px; border-top-right-radius: 4px; padding: 8px 16px;
}
QTabBar::tab:selected {
    background-color: #f7f1df; color: #26353a; font-weight: bold; border-top: 2px solid #a65d00; border-bottom: 1px solid #f7f1df;
}
QPushButton { border-radius: 5px; background-color: #f7f1df; border: 1px solid #bfb291; color: #26353a; padding: 6px 14px; }
QPushButton:hover { background-color: #ebe2ca; border-color: #a69876; }
QPushButton#accentButton, QPushButton#secPrimaryBtn {
    background-color: #196ca8; color: #faf6eb; border: 1px solid #125382; border-radius: 5px; font-weight: bold;
}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover { background-color: #125382; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #faf5e6; border: 1px solid #bfb291; border-radius: 5px; padding: 5px 9px;
}
QLineEdit:focus, QComboBox:hover { border-color: #a65d00; }
QListWidget { background-color: #e6dec4; border-right: 1px solid #cec2a2; padding: 4px 2px; }
QListWidget::item { padding: 8px 13px; margin: 2px 6px; border-radius: 5px; }
QListWidget::item:selected { background-color: #dde8ef; border-left: 3px solid #a65d00; color: #196ca8; font-weight: bold; }
QHeaderView::section { background-color: #e6dec4; color: #52666d; border-bottom: 1px solid #cec2a2; padding: 6px 9px; }
QTableView, QTreeView { background-color: #f7f1df; alternate-background-color: #efe7d0; border: 1px solid #cec2a2; border-radius: 5px; }
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#secKpiTile, QFrame#secStatusCard, QFrame#paSampleCard, QFrame#secHeroHeader {
    background-color: #f7f1df; border: 1px solid #cec2a2; border-radius: 5px;
}
QProgressBar { background-color: #e4dabf; border-radius: 4px; }
QProgressBar::chunk { background-color: #a65d00; border-radius: 4px; }
QSlider::handle:horizontal { background: #a65d00; }
QSlider::sub-page:horizontal { background: #196ca8; }
QToolTip { background-color: #26353a; color: #f7f1df; border: 1px solid #a65d00; border-radius: 5px; }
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
