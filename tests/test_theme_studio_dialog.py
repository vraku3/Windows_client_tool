"""Headless UI tests for ThemeStudioDialog (src/ui/theme_studio_dialog.py)."""
from __future__ import annotations

import json
from types import SimpleNamespace

from PyQt6.QtWidgets import QFileDialog, QMessageBox

from ui.theme_studio_dialog import ThemeStudioDialog, _ThemeSwatchStrip


class _FakeTheme:
    THEMES = ("dark", "light", "mono")

    def __init__(self):
        self.current_theme = "dark"
        self.accent_override = ""
        self.font_scale = 100
        self.radius_mode = "modern"
        self.density = "standard"
        self.font_family = "Segoe UI"
        self.crisp_borders = False
        self.applied = []

    def apply_theme(self, theme_id, **kwargs):
        self.current_theme = theme_id
        self.applied.append((theme_id, kwargs))


class _FakeConfig:
    def __init__(self):
        self.values = {}
        self.saved = 0

    def set(self, key, value):
        self.values[key] = value

    def save(self):
        self.saved += 1


def _make_app():
    return SimpleNamespace(theme=_FakeTheme(), config=_FakeConfig())


def test_theme_studio_select_preview_reset_and_cancel(qapp):
    app = _make_app()
    dlg = ThemeStudioDialog(app)
    assert "Theme Studio" in dlg.windowTitle()

    # Exercise swatch paintEvent
    strip = _ThemeSwatchStrip("dark")
    strip.resize(160, 22)
    strip.grab()

    # Switch theme and customize
    dlg._select_theme("light")
    assert dlg._card_buttons["light"].text() == "Active"
    assert dlg._card_buttons["dark"].text() == "Preview"
    assert app.theme.applied[-1][0] == "light"

    dlg._crisp_chk.setChecked(True)
    dlg._reset_customizations()
    assert dlg._crisp_chk.isChecked() is False

    # Cancel restores original theme
    dlg._on_cancel()
    assert app.theme.applied[-1][0] == "dark"


def test_theme_studio_save_export_and_import(qapp, tmp_path, monkeypatch):
    app = _make_app()
    dlg = ThemeStudioDialog(app)
    dlg._select_theme("mono")
    dlg._crisp_chk.setChecked(True)

    preset_file = tmp_path / "preset.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *_a, **_kw: (str(preset_file), "JSON"))
    dlg._export_preset()
    data = json.loads(preset_file.read_text(encoding="utf-8"))
    assert data["theme"] == "mono"
    assert data["crisp_borders"] is True

    # Reset then import back
    dlg._select_theme("dark")
    dlg._crisp_chk.setChecked(False)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_kw: (str(preset_file), "JSON"))
    dlg._import_preset()
    assert dlg._selected_theme == "mono"
    assert dlg._crisp_chk.isChecked() is True

    # Invalid JSON triggers warning
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    warned = []
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_kw: (str(bad_file), "JSON"))
    monkeypatch.setattr(QMessageBox, "warning", lambda *_a, **_kw: warned.append(True))
    dlg._import_preset()
    assert warned == [True]

    # Save persists all settings
    dlg._on_save()
    assert app.config.saved == 1
    assert app.config.values["app.theme"] == "mono"
    assert app.config.values["app.theme_crisp_borders"] is True
