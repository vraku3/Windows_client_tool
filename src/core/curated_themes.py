"""Five curated multi-hue themes + live QSS customization engine (Zero Qt).

Themes added alongside Dark, Light, and the 4 Phosphor themes:
  - nord            (Nord Frost — Arctic slate dark)
  - dracula         (Dracula — Deep purple-charcoal dark)
  - catppuccin      (Catppuccin Mocha — Warm espresso dark)
  - tokyo_night     (Tokyo Night — Deep indigo neon dark)
  - solarized_light (Solarized Light — Warm parchment light)

Each theme derives its QSS cleanly from dark.qss or light.qss via exact token
remapping so every future widget added to dark.qss/light.qss is themed for free,
while providing its own bespoke WCAG-AA (>= 4.5:1) semantic, chrome, and chart
palettes.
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
        label="Nord Frost",
        tagline="Arctic polar slate with cool frost-cyan accents",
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
        label="Dracula",
        tagline="Iconic twilight charcoal with vibrant violet & cyan",
        base="dark",
        bg="#1e1f29",
        surface="#282a36",
        elevated="#343746",
        hover="#3e4254",
        border="#44475a",
        border_strong="#5a5f7a",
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
        label="Catppuccin Mocha",
        tagline="Warm cozy espresso with soothing pastel sapphire",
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
        label="Tokyo Night",
        tagline="Deep midnight indigo with crisp neon-blue highlights",
        base="dark",
        bg="#16161e",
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
        label="Solarized Light",
        tagline="Warm paper parchment designed for zero eye strain",
        base="light",
        bg="#fdf6e3",
        surface="#fffdf7",
        elevated="#eee8d5",
        hover="#e6dfc9",
        border="#d8d0b8",
        border_strong="#c4bba0",
        text="#24343a",
        muted="#586e75",
        accent="#196ca8",
        accent_hover="#125382",
        accent_tint="#e6f1f8",
        success="#227a2c",
        warning="#9a6500",
        error="#c82829",
        info="#196ca8",
        match="#6c5ce7",
        chart_series=(
            "#196ca8", "#b56500", "#1f7a3e", "#b8336a",
            "#0e7c86", "#c82829", "#6c5ce7", "#7b7400", "#657b83",
        ),
    ),
}

CURATED_LABELS: Dict[str, str] = {k: v.label for k, v in CURATED_THEMES.items()}

#: Custom accent overrides users can apply on top of any theme in Theme Studio.
ACCENT_OVERRIDES: Dict[str, Tuple[str, str, str]] = {
    # id -> (label, dark_accent, light_accent)
    "": ("Theme Default", "", ""),
    "blue": ("Fluent Blue", "#388bfd", "#0969da"),
    "emerald": ("Emerald", "#3fb950", "#147030"),
    "violet": ("Violet", "#a371f7", "#7340d3"),
    "amber": ("Amber", "#e3b341", "#9a6700"),
    "crimson": ("Crimson", "#f85149", "#c21f2c"),
    "teal": ("Teal", "#2dd4bf", "#0f766e"),
    "rose": ("Rose", "#f778ba", "#bf3989"),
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
    ("Segoe UI (Default)", "Segoe UI"),
    ("Segoe UI Variable", "Segoe UI Variable"),
    ("Calibri", "Calibri"),
    ("Consolas (Mono)", "Consolas"),
)

_HEX_RE = re.compile(r"#[0-9a-fA-F]{6}\b")
_FONT_PX_RE = re.compile(r"(font-size\s*:\s*)(\d+)(px)")
_RADIUS_PX_RE = re.compile(r"(border-(?:top-left-|top-right-)?radius\s*:\s*)(\d+)(px)")
_PAD_2_RE = re.compile(r"(padding\s*:\s*)(\d+)px\s+(\d+)px")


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
        "overlay_surface": "#16202a" if s.base == "light" else s.bg,
        "overlay_text": "#f3f6fa" if s.base == "light" else s.text,
        "overlay_text_muted": "#9eb2c9" if s.base == "light" else s.muted,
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
        "#f3f6fa": s.bg,
        "#f8fafc": s.bg,
        "#f4f7fb": s.elevated,
        "#edf1f7": s.elevated,
        "#eef3f9": s.hover,
        "#e8eff8": s.hover,
        "#e2eaf4": s.hover,
        "#ffffff": s.surface,
        "#d8e0ea": s.border,
        "#dde4ed": s.border,
        "#e2e8f0": s.border,
        "#c5d0de": s.border_strong,
        "#9eb2c9": s.border_strong,
        "#16202a": s.text,
        "#2c3a4b": s.text,
        "#364556": s.text,
        "#516072": s.muted,
        "#5d6d80": s.muted,
        "#0969da": s.accent,
        "#0860ca": s.accent,
        "#085ec2": s.accent,
        "#0550ae": s.accent_hover,
        "#044698": s.accent_hover,
        "#e8f3ff": s.accent_tint,
        "#ddf4ff": s.accent_tint,
        "#f0f7ff": s.accent_tint,
        "#f4f8fd": s.hover,
        "#147030": s.success,
        "#8f5900": s.warning,
        "#9a6700": s.warning,
        "#c21f2c": s.error,
        "#cf222e": s.error,
    }


def recolour_qss(base_qss: str, theme: str) -> str:
    """Remap colors from `dark.qss` or `light.qss` into a curated theme."""
    spec = CURATED_THEMES[theme]
    mapping = _light_token_map(spec) if spec.base == "light" else _dark_token_map(spec)
    return _HEX_RE.sub(lambda m: mapping.get(m.group(0).lower(), m.group(0)), base_qss)


def apply_customizations(
    qss: str,
    theme: str,
    accent_override: str = "",
    font_scale: int = 100,
    radius_mode: str = "modern",
    density: str = "standard",
    font_family: str = "Segoe UI",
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
            accents_to_replace = {"#0969da", "#0860ca", "#2f81f7", "#388bfd", "#0078d4", "#007acc"}
            if spec is not None:
                accents_to_replace.add(spec.accent.lower())
            out = _HEX_RE.sub(
                lambda m: target if m.group(0).lower() in accents_to_replace else m.group(0),
                out,
            )

    # 2. UI Font Family
    if font_family and font_family != "Segoe UI":
        out = out.replace('"Segoe UI", sans-serif', f'"{font_family}", "Segoe UI", sans-serif')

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
            return f"{m.group(1)}{min(2, r)}{m.group(3)}" if r <= 10 else m.group(0)
        out = _RADIUS_PX_RE.sub(_sharp, out)
    elif radius_mode == "soft":
        def _soft(m: re.Match) -> str:
            r = int(m.group(2))
            return f"{m.group(1)}{min(12, r + 4)}{m.group(3)}" if 1 <= r <= 10 else m.group(0)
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
            out = out.replace("#d8e0ea", "#9eb2c9").replace("#c5d0de", "#7c93ad")
        else:
            out = out.replace("#30363d", "#525e6d").replace("#3b434d", "#667486")

    return out
