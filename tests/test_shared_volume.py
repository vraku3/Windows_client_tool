"""Tests for Shared Volume (Volum Comun) engine, hotkey service, and UI module."""
from __future__ import annotations

import ast
from pathlib import Path

from PyQt6.QtWidgets import QApplication

from modules.shared_volume.audio_engine import AudioOutput, list_audio_outputs
from modules.shared_volume.hotkey_service import SharedVolumeService
from modules.shared_volume.shared_volume_module import SharedVolumeModule


def test_shared_volume_engine_has_no_qt_or_pythoncom():
    root = Path(__file__).resolve().parents[1] / "src" / "modules" / "shared_volume"
    for name in ("audio_engine.py", "hotkey_service.py"):
        tree = ast.parse((root / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("PyQt6"), f"Forbidden PyQt6 in {name}"
                    assert alias.name != "pythoncom", f"Forbidden pythoncom in {name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("PyQt6"), f"Forbidden PyQt6 in {name}"
                assert node.module != "pythoncom", f"Forbidden pythoncom in {name}"


def test_list_audio_outputs_returns_valid_records():
    outputs = list_audio_outputs()
    assert isinstance(outputs, list)
    for out in outputs:
        assert isinstance(out, AudioOutput)
        assert 0 <= out.volume_pct <= 100
        assert isinstance(out.name, str) and len(out.name) > 0


def test_shared_volume_module_lifecycle_and_ui():
    _app = QApplication.instance() or QApplication([])
    mod = SharedVolumeModule()
    mod.on_start(None)
    widget = mod.create_widget()
    assert widget is not None
    mod.on_activate()
    mod.on_deactivate()
    mod.on_stop()
    assert not mod._service.is_running


def test_shared_volume_service_settings_update_when_stopped():
    svc = SharedVolumeService()
    svc.update_settings(
        step_pct=5,
        sync_mute=True,
        excluded_ids=["dev-1"],
        multipliers={"dev-2": 1.5},
        max_caps={"dev-2": 60},
    )
    assert svc._step_pct == 5
    assert svc._sync_mute is True
    assert "dev-1" in svc._excluded_ids
    assert svc._multipliers["dev-2"] == 1.5
    assert svc._max_caps["dev-2"] == 60
    assert not svc.is_running


def test_volume_osd_overlay_renders_in_both_themes():
    from modules.shared_volume.osd_overlay import VolumeOsdOverlay

    _app = QApplication.instance() or QApplication([])
    osd = VolumeOsdOverlay(theme="dark")
    sample = [
        AudioOutput("id-1", "Speakers (XMOS USB Audio)", 24, False, True),
        AudioOutput("id-2", "Speakers (HiDock H1)", 42, True, False),
    ]
    osd.show_levels(sample, header="Shared Volume (+2%)")
    osd.repaint()
    osd.set_theme("light")
    osd.repaint()
    osd.hide()
