"""Wave 3 UI/UX regression tests for stage stepper cards, Dry Run toggle,
Store tab filter, Activity pagination, and mono log role."""
from __future__ import annotations

from types import SimpleNamespace


def test_run_all_stage_stepper_badges_and_dry_run_toggle(qapp):
    from modules.updates.run_all_controller import RunAllSnapshot
    from modules.updates.run_all_tab import _RunAllTab

    tab = _RunAllTab()
    assert tab._log.objectName() == "mono"
    assert tab._run_btn.text() == "Run All"

    tab._chk_dry_run.setChecked(True)
    assert tab._run_btn.text() == "Preview Run All"
    tab._chk_dry_run.setChecked(False)
    assert tab._run_btn.text() == "Run All"

    snap = RunAllSnapshot(
        run_id="r1",
        state="completed",
        stages=("wu", "winget", "dism"),
        stage_states=(
            ("wu", "done"),
            ("winget", "failed"),
            ("dism", "reboot_required"),
        ),
    )
    tab._on_snapshot(snap)
    assert tab._stage_badges["wu"].objectName() == "statusSuccess"
    assert tab._stage_badges["winget"].objectName() == "statusError"
    assert tab._stage_badges["dism"].objectName() == "statusWarning"
    assert "Reboot" in tab._stage_badges["dism"].text()


def test_store_tab_search_filter_and_mono_log(qapp):
    from modules.updates.store_updates_tab import _StoreUpdatesTab
    from modules.updates.winget_updater import AppUpdate

    tab = _StoreUpdatesTab()
    assert tab._log.objectName() == "mono"
    tab.set_updates([
        AppUpdate("Calculator", "9WZDNCRFHVN5", "1.0", "2.0", "msstore"),
        AppUpdate("Notepad", "9MSMLRH6LZF3", "1.0", "2.0", "msstore"),
        AppUpdate("Git", "Git.Git", "2.40", "2.45", "winget"),
    ])
    assert tab._table.rowCount() == 2
    tab._filter_edit.setText("calc")
    assert tab._table.isRowHidden(0) is False
    assert tab._table.isRowHidden(1) is True
    assert "Showing 1 of 2" in tab._filter_count_lbl.text()


def test_activity_widget_pagination_show_all(qapp):
    from modules.updates.activity_widget import ActivityWidget

    w = ActivityWidget()
    w._entries = [
        {
            "ts": f"2026-12-01T00:{i:02d}:00",
            "id": f"App.{i}",
            "name": f"App {i}",
            "source": "winget",
            "version_before": "1.0",
            "version_offered": "2.0",
            "version_after": "2.0",
            "outcome": "UPDATED",
            "context": "run_all",
            "detail": "ok",
        }
        for i in range(25)
    ]
    w._render()
    assert w._table.rowCount() == 20
    assert "Showing 20 of 25" in w._status.text()
    assert w._show_all_btn.isHidden() is False

    w._toggle_show_all()
    assert w._table.rowCount() == 25
    assert "Showing 25 activities" in w._status.text()
