"""Wave 4 regression tests: winget 0x8A150014 & msstore fallback, disk preflight,
pending_reboot.cancel_restart, metered preflight, RunAll Pause/Skip/Presets/Summary,
atomic history_writer, CSV formula escape, history dialog semantic colors, and
AST zero-top-level-pywin32 SAC safety guard."""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace


def test_winget_fetch_updates_handles_0x8a150014_and_msstore_fallback(monkeypatch):
    from modules.updates import winget_updater

    # 0x8A150014 -> empty list, no RuntimeError
    def fake_no_updates(args, returncode_out=None, **kw):
        if returncode_out is not None:
            returncode_out.append(-1978335212)  # signed 0x8A150014
        return "No applicable update found."

    monkeypatch.setattr(winget_updater, "_run_winget", fake_no_updates)
    assert winget_updater.fetch_updates() == []

    # msstore failure -> falls back to --source winget
    calls = []

    def fake_msstore_fail(args, returncode_out=None, **kw):
        calls.append(args)
        if "--source" not in args:
            if returncode_out is not None:
                returncode_out.append(1)
            return "Failed when searching source: msstore certificate error"
        if returncode_out is not None:
            returncode_out.append(0)
        return (
            "Name   Id         Version Available Source\n"
            "------------------------------------------\n"
            "7-Zip  7zip.7zip  24.0    24.09     winget\n"
        )

    monkeypatch.setattr(winget_updater, "_run_winget", fake_msstore_fail)
    res = winget_updater.fetch_updates()
    assert len(res) == 1 and res[0].winget_id == "7zip.7zip"
    assert any("--source" in c and "winget" in c for c in calls)


def test_disk_space_winget_preflight(monkeypatch):
    from core import disk_space

    monkeypatch.setattr(disk_space, "get_free_bytes", lambda _p: int(1.0 * (1024 ** 3)))
    msg = disk_space.check_winget_preflight("C:\\")
    assert msg is not None and "2.0 GB" in msg

    monkeypatch.setattr(disk_space, "get_free_bytes", lambda _p: int(10.0 * (1024 ** 3)))
    assert disk_space.check_winget_preflight("C:\\") is None


def test_pending_reboot_cancel_restart(monkeypatch):
    import subprocess
    from core import pending_reboot

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    ok, msg = pending_reboot.cancel_restart()
    assert ok is True and "cancelled" in msg.casefold()


def test_reboot_preflight_metered_warning():
    from modules.updates.reboot_preflight import RebootPreflight

    pf = RebootPreflight(reasons=[], metered_network=True)
    assert any("Metered" in w for w in pf.environment_warnings())


def test_history_writer_atomic_and_corrupt_recovery(tmp_path):
    from modules.updates import history_writer

    history_writer.append_run(str(tmp_path), freed_bytes=1024, updates_installed=2, winget_count=3)
    rows = history_writer.load_history(str(tmp_path))
    assert len(rows) == 1 and rows[0]["updates"] == 2

    # Corrupt file recovers cleanly
    path = tmp_path / "updates" / "history.json"
    path.write_text("{corrupt json", encoding="utf-8")
    assert history_writer.load_history(str(tmp_path)) == []


def test_export_csv_neutralizes_formula_injection():
    from modules.updates.export_csv import app_offers_to_csv
    from modules.updates.winget_updater import AppUpdate

    csv_text = app_offers_to_csv([
        AppUpdate("=CMD|' /C calc'!A0", "+bad.id", "-1.0", "@2.0", "winget"),
    ])
    assert "'=CMD" in csv_text
    assert "'+bad.id" in csv_text
    assert "'-1.0" in csv_text
    assert "'@2.0" in csv_text


def test_run_all_pause_resume_skip_and_presets(qapp):
    from modules.updates.run_all_tab import _RunAllTab

    tab = _RunAllTab()
    tab._apply_preset(("winget", "store"))
    assert tab._selected_stages() == ["winget", "store"]

    ctrl = tab._controller
    ctrl._rebuild_snapshot(run_id="r1", state="running", stages=("wu", "winget"), total_stages=2, stage_index=1)
    ctrl.request_pause()
    assert ctrl.snapshot.state == "paused" and ctrl.snapshot.paused is True
    assert tab._pause_btn.text() == "Resume"

    ctrl.request_resume()
    assert ctrl.snapshot.state == "running" and ctrl.snapshot.paused is False
    assert tab._pause_btn.text() == "Pause"

    ctrl.request_skip_stage()
    assert ctrl._skip_stage_event.is_set() is True


def test_no_top_level_pythoncom_or_win32com_imports_in_updates():
    updates_dir = Path(__file__).resolve().parent.parent / "src" / "modules" / "updates"
    violations = []
    for py_file in updates_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith(("pythoncom", "win32com")):
                        violations.append(f"{py_file.name}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith(("pythoncom", "win32com")):
                    violations.append(f"{py_file.name}:{node.lineno}: from {node.module}")
    assert violations == []
