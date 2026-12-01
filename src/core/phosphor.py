"""Phosphor-style themes, derived from the dark theme. No Qt.

Green, amber and blue phosphor and a plain monochrome: one hue on a near-black
screen, like a terminal. Rather than four more 470-line stylesheets to keep in
step with `dark.qss` forever, each theme is `dark.qss` recoloured on load: every
colour in it is mapped onto a ramp from the theme's background to its
foreground by brightness, so a rule added to `dark.qss` tomorrow is themed for
free. The handful of colours that carry meaning (accent, selection, status) are
mapped explicitly instead of by brightness, because brightness would make a
blue accent and a dark selection nearly invisible.

`palettes()` builds the matching semantic and chrome palettes for Python-drawn
colours; `tests/test_semantic_colors.py` and `test_chrome_colors.py` hold every
one of them to the same contrast rules as dark and light.
"""
import re
from typing import Dict, Tuple

#: name -> (foreground, background). Foregrounds are the classic phosphor hues.
PHOSPHOR_THEMES: Dict[str, Tuple[str, str]] = {
    "green": ("#4dff88", "#031003"),
    "amber": ("#ffb000", "#140a00"),
    "blue": ("#5cc8ff", "#00101c"),
    "mono": ("#e6e6e6", "#000000"),
}

LABELS = {
    "dark": "Dark",
    "light": "Soft Daylight (Eye-Care Light)",
    "nord": "Nordic Editorial",
    "dracula": "Dracula Studio Pro",
    "catppuccin": "Catppuccin Cozy Plush",
    "tokyo_night": "Tokyo Cyber Instrument",
    "solarized_light": "Warm Parchment Editorial",
    "green": "Green phosphor",
    "amber": "Amber phosphor",
    "blue": "Blue phosphor",
    "mono": "Monochrome",
}

#: The dark theme's own pane and text greys: the two ends of the ramp.
_DARK_BG_LEVEL, _DARK_FG_LEVEL = 30, 212
_HEX = re.compile(r"#[0-9a-fA-F]{6}\b")

#: Colours that mean something. value = ramp position 0..1, or a semantic role.
_EXPLICIT = {
    "#0d1117": 0.0, "#141920": 0.04, "#161b22": 0.07, "#21262d": 0.11,
    "#1c2d3e": 0.16, "#292f38": 0.15, "#1f242c": 0.10, "#1c2128": 0.09,
    "#30363d": 0.20, "#3b434d": 0.25, "#484f58": 0.30,
    "#6e7681": 0.45, "#9ea7b3": 0.72, "#c9d1d9": 0.85, "#e6edf3": 0.96,
    "#007acc": 0.42, "#0a5a8f": 0.34, "#094771": 0.24, "#264f78": 0.28,
    "#2f81f7": 0.45, "#388bfd": 0.50, "#1f6feb": 0.36, "#1c3d6e": 0.26, "#0078d4": 0.42,
    "#4ec9b0": "success", "#3fb950": "success",
    "#f44747": "error", "#f44336": "error", "#f85149": "error", "#c42b1c": "error",
    "#e5c07b": "warning", "#e3b341": "warning",
    "#4fc3f7": "info", "#58a6ff": "info",
}

#: Status colours shared by every phosphor theme; success follows the hue.
_STATUS = {"warning": "#ffd24d", "error": "#ff7070", "info": "#6fd3ff", "match": "#e08cff"}


def _rgb(hex_colour: str) -> Tuple[int, int, int]:
    h = hex_colour.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def mix(background: str, foreground: str, t: float) -> str:
    t = max(0.0, min(1.0, t))
    a, b = _rgb(background), _rgb(foreground)
    return "#{:02x}{:02x}{:02x}".format(*(round(x + (y - x) * t) for x, y in zip(a, b)))


def _level(hex_colour: str) -> float:
    r, g, b = _rgb(hex_colour)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ramp_position(hex_colour: str) -> float:
    """Where a dark-theme colour sits between the dark pane (0) and dark text (1)."""
    return max(0.0, min(1.0, (_level(hex_colour) - _DARK_BG_LEVEL) / (_DARK_FG_LEVEL - _DARK_BG_LEVEL)))


def recolour_qss(dark_qss: str, theme: str) -> str:
    """`dark.qss` with every colour mapped into `theme`'s ramp."""
    fg, bg = PHOSPHOR_THEMES[theme]
    status = {"success": fg, **_STATUS}

    def swap(match) -> str:
        original = match.group(0).lower()
        target = _EXPLICIT.get(original)
        if isinstance(target, str):
            return status[target]
        if target is not None:
            return mix(bg, fg, target)
        return mix(bg, fg, ramp_position(original))

    remapped = _HEX.sub(swap, dark_qss)
    surface = mix(bg, fg, 0.07)
    elevated = mix(bg, fg, 0.12)
    sel_bg = mix(bg, fg, 0.16)
    border = mix(bg, fg, 0.30)
    border_hi = mix(bg, fg, 0.52)
    text_hi = mix(bg, fg, 0.96)
    text_dim = mix(bg, fg, 0.68)
    btn_fill = mix(bg, fg, 0.88)
    crt_identity = f"""
/* =========================================================================
   AUTHENTIC CRT PHOSPHOR TERMINAL / OSCILLOSCOPE IDENTITY ({theme.upper()})
   ========================================================================= */
QWidget {{ font-family: "Cascadia Mono", "Consolas", monospace; }}
QMenuBar, QToolBar {{
    background-color: {bg}; border-bottom: 1px solid {border}; padding: 3px 8px;
}}
QMenuBar::item:selected {{ background-color: {sel_bg}; color: {fg}; }}
QToolButton {{ border-radius: 2px; padding: 4px 9px; border: 1px solid transparent; }}
QToolButton:hover {{ background-color: {elevated}; border-color: {fg}; color: {fg}; }}
QToolButton:checked {{ background-color: {sel_bg}; border-color: {fg}; color: {fg}; }}
QStatusBar {{ background-color: {bg}; color: {text_dim}; border-top: 1px solid {border}; }}
QMenu {{ background-color: {surface}; border: 1px solid {border_hi}; border-radius: 2px; padding: 4px; }}
QMenu::item {{ padding: 5px 18px 5px 10px; border-radius: 1px; }}
QMenu::item:selected {{ background-color: {fg}; color: {bg}; font-weight: bold; }}
QMenu::separator {{ height: 1px; background-color: {border}; margin: 4px 6px; }}

/* Machined CRT Buttons */
QPushButton {{
    background-color: {elevated}; color: {text_hi}; border: 1px solid {border};
    border-radius: 2px; padding: 5px 14px;
}}
QPushButton:hover {{ background-color: {sel_bg}; border-color: {fg}; color: {fg}; }}
QPushButton:pressed {{ background-color: {bg}; border-color: {fg}; }}
QPushButton:disabled {{ background-color: {bg}; color: {mix(bg, fg, 0.35)}; border-color: {mix(bg, fg, 0.18)}; }}
QPushButton#accentButton, QPushButton#secPrimaryBtn {{
    background-color: {btn_fill}; color: {bg}; border: 1px solid {fg}; font-weight: bold; border-radius: 2px; padding: 5px 16px;
}}
QPushButton#accentButton:hover, QPushButton#secPrimaryBtn:hover {{
    background-color: {fg}; color: {bg};
}}
QPushButton#chip, QPushButton#filterChip {{
    background-color: {surface}; color: {text_dim}; border: 1px solid {border}; border-radius: 2px; padding: 4px 11px;
}}
QPushButton#chip:hover, QPushButton#filterChip:hover {{ border-color: {fg}; color: {fg}; }}
QPushButton#chip:checked, QPushButton#filterChip:checked {{
    background-color: {fg}; color: {bg}; border-color: {fg}; font-weight: bold;
}}
QPushButton#toolCardHeader {{
    background-color: {surface}; color: {text_hi}; border: 1px solid {border}; border-radius: 2px; padding: 7px 12px;
}}
QPushButton#toolCardHeader:hover {{ border-color: {fg}; background-color: {elevated}; }}
QPushButton#sidebarGroupHeader {{ color: {border_hi}; font-size: 10px; font-weight: bold; padding: 10px 12px 4px 12px; }}
QPushButton#sidebarGroupHeader:hover {{ color: {fg}; }}

/* Phosphor-Lit Inputs & Indicators */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit, QPlainTextEdit {{
    background-color: {bg}; color: {text_hi}; border: 1px solid {border}; border-radius: 2px; padding: 5px 9px;
}}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:hover, QSpinBox:focus, QDoubleSpinBox:focus {{
    border: 1px solid {fg};
}}
QComboBox QAbstractItemView {{
    background-color: {surface}; color: {text_hi}; border: 1px solid {fg}; border-radius: 2px;
    selection-background-color: {fg}; selection-color: {bg};
}}
QCheckBox::indicator, QRadioButton::indicator {{
    background-color: {bg}; border: 1px solid {border_hi}; border-radius: 2px;
}}
QRadioButton::indicator {{ border-radius: 8px; }}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {fg}; }}
QCheckBox::indicator:checked, QRadioButton::indicator:checked {{ background-color: {fg}; border-color: {fg}; }}

/* Terminal Tabs, Sidebar & Tables */
QTabWidget::pane {{ border: 1px solid {border}; border-radius: 2px; background-color: {bg}; }}
QTabBar::tab {{
    background-color: {surface}; color: {text_dim}; border: 1px solid {border}; border-bottom: none;
    border-top-left-radius: 2px; border-top-right-radius: 2px; padding: 6px 14px; margin-right: 2px;
}}
QTabBar::tab:selected {{
    background-color: {bg}; color: {fg}; font-weight: bold; border-top: 2px solid {fg}; border-bottom: 1px solid {bg};
}}
QTabBar::tab:hover:!selected {{ background-color: {elevated}; color: {fg}; }}
QListWidget {{ background-color: {bg}; border-right: 1px solid {border}; padding: 4px 0; }}
QListWidget::item {{ padding: 8px 14px; border-left: 4px solid transparent; color: {text_dim}; }}
QListWidget::item:selected {{ background-color: {sel_bg}; border-left: 4px solid {fg}; color: {fg}; font-weight: bold; }}
QListWidget::item:hover:!selected {{ background-color: {surface}; color: {text_hi}; }}
QHeaderView::section {{
    background-color: {surface}; color: {fg}; font-weight: bold;
    border-bottom: 1px solid {border_hi}; border-right: 1px solid {border}; padding: 5px 9px;
}}
QHeaderView::section:hover {{ background-color: {sel_bg}; }}
QTableView, QTreeView, QListView {{
    background-color: {bg}; alternate-background-color: {surface}; border: 1px solid {border}; border-radius: 2px;
    selection-background-color: {sel_bg}; selection-color: {fg};
}}

/* Terminal Cards, GroupBox & Command Palette */
QGroupBox {{ border: 1px solid {border}; border-radius: 2px; margin-top: 14px; padding: 10px 9px 9px 9px; color: {fg}; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 6px; color: {fg}; }}
QSplitter::handle {{ background-color: {border}; }}
QSplitter::handle:hover {{ background-color: {fg}; }}
QFrame#card, QFrame#kpiTile, QFrame#chartCard, QFrame#glanceTile, QFrame#controlPanelCard,
QFrame#secKpiTile, QFrame#secStatusCard, QFrame#secControlCard, QFrame#secPanelCard,
QFrame#secFilterBar, QFrame#secCategoryBar, QFrame#secHeroHeader, QFrame#paSampleCard,
QFrame#paFindingCard, QFrame#paSummaryBanner, QFrame#recoCard, QFrame#tweakRow {{
    background-color: {surface}; border: 1px solid {border}; border-radius: 2px;
}}
QFrame#controlPanelCard:hover, QFrame#secStatusCard:hover, QFrame#secControlCard:hover,
QFrame#paSampleCard:hover, QFrame#tweakRow:hover, QFrame#secKpiTile[clickable="true"]:hover {{
    background-color: {elevated}; border-color: {fg};
}}
QWidget#detailPane {{
    background-color: {surface}; color: {text_hi}; border: 1px solid {border}; border-radius: 2px; padding: 7px;
}}
QDialog#commandPalette {{ background-color: {bg}; border: 1px solid {fg}; border-radius: 2px; }}
QDialog#commandPalette QLineEdit {{ background-color: {surface}; border-bottom: 1px solid {border_hi}; padding: 10px 14px; }}

/* CRT Progress, Sliders, Inverted Tooltips & Scrollbars */
QProgressBar {{ background-color: {bg}; border: 1px solid {border}; border-radius: 2px; }}
QProgressBar::chunk {{ background-color: {fg}; border-radius: 1px; }}
QSlider::groove:horizontal {{ background: {border}; height: 3px; border-radius: 1px; }}
QSlider::handle:horizontal {{ background: {fg}; border: 1px solid {bg}; width: 12px; height: 14px; margin: -6px 0; border-radius: 1px; }}
QSlider::sub-page:horizontal {{ background: {fg}; }}
QToolTip {{ background-color: {fg}; color: {bg}; border: 1px solid {fg}; border-radius: 2px; padding: 5px 9px; font-weight: bold; }}
QScrollBar:vertical {{ width: 7px; }}
QScrollBar:horizontal {{ height: 7px; }}
QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{ background: {border_hi}; border-radius: 1px; }}
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover {{ background: {fg}; }}
"""
    return f"{remapped}\n{crt_identity}"


def palettes(theme: str) -> Tuple[Dict[str, str], Dict[str, str], str]:
    """(semantic palette, chrome palette, pane background) for `theme`."""
    fg, bg = PHOSPHOR_THEMES[theme]
    semantic = {"success": fg, **_STATUS}
    chrome = {
        "surface": mix(bg, fg, 0.07),
        "surface_selected": mix(bg, fg, 0.16),
        "surface_inactive": mix(bg, fg, 0.04),
        "outline": mix(bg, fg, 0.38),
        "text": mix(bg, fg, 0.96),
        "text_muted": mix(bg, fg, 0.72),
        "overlay_surface": "#141414",
        "overlay_text": "#f0f0f0",
        "overlay_text_muted": "#b0b0b0",
        "notice_border": mix(bg, fg, 0.30),
    }
    return semantic, chrome, bg
