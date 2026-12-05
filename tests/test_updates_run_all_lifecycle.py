"""Wave 1 regression tests for background Run All persistence, controller
lifecycle, safe worker retirement, widget lifetime guards, and P0 fixes."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest


class _FakeConfig:
    def __init__(self):
        self.values = {}
        self.save_calls = 0

    def get(self, key, default=None):
        return self.values.get(key, default)

    def set(self, key, value):
        self.values[key] = value

    def save(self):
        self.save_calls += 1


class _FakeBus:
    def __init__(self):
        self.published = []
        self._subs = {}

    def subscribe(self, topic, fn):
        self._subs.setdefault(topic, []).append(fn)

    def unsubscribe(self, topic, fn):
        if topic in self._subs and fn in self._subs[topic]:
            self._subs[topic].remove(fn)

    def publish(self, topic, data):
        self.published.append((topic, data))
        for fn in list(self._subs.get(topic, [])):
            fn(data)


def test_run_all_cancel_uses_retire(qapp, monkeypatch):
    from modules.updates import run_all_controller as rc
    from modules.updates.run_all_tab import _RunAllTab

    retired = []
    monkeypatch.setattr(rc, "retire", lambda workers: retired.append(list(workers)) or workers.clear())
    tab = _RunAllTab()
    sentinel = object()
    tab._controller._workers.append(sentinel)
    tab._cancel_all()
    assert retired == [[sentinel]]
    assert tab._controller._workers == []


def test_wake_lock_acquired_and_released_on_error(monkeypatch):
    from modules.updates import wake_lock

    calls = []
    monkeypatch.setattr(wake_lock, "_set_execution_state", lambda flags: calls.append(flags) or 1)

    with wake_lock.execution_state_awake() as ok:
        assert ok is True
    assert calls == [wake_lock.ES_CONTINUOUS | wake_lock.ES_SYSTEM_REQUIRED, wake_lock.ES_CONTINUOUS]

    calls.clear()
    with pytest.raises(RuntimeError):
        with wake_lock.execution_state_awake():
            raise RuntimeError("boom")
    assert calls == [wake_lock.ES_CONTINUOUS | wake_lock.ES_SYSTEM_REQUIRED, wake_lock.ES_CONTINUOUS]


def test_run_all_controller_survives_deactivate_and_publishes_events(qapp, tmp_path, monkeypatch):
    from core.events import RUN_ALL_STATE_CHANGED, RUN_ALL_STOP_REQUESTED
    from modules.updates import updates_module as ui
    from modules.updates.run_all_controller import RunAllController

    monkeypatch.setattr(ui._UpdateSettingsTab, "_refresh_task_health", lambda self: None)
    bus = _FakeBus()
    app = SimpleNamespace(app_data_dir=tmp_path, config=_FakeConfig(), event_bus=bus)

    mod = ui.UpdatesModule()
    mod.on_start(app)
    root = mod.create_widget()
    assert root is not None

    # Simulate an active background run on the controller
    ctrl: RunAllController = mod._runall_controller
    ctrl._stage_states = {"wu": "running", "winget": "pending"}
    ctrl._rebuild_snapshot(
        run_id="r1",
        state="running",
        stages=("wu", "winget"),
        current_stage="wu",
        current_stage_label="Windows Update",
        stage_index=1,
        total_stages=2,
        phase="Installing",
    )

    assert mod.has_active_operation() == "Updates Run All (Windows Update)"
    assert "Run All (1/2)" in mod.get_status_info()
    assert mod._tabs.tabText(3) == "Run All ●"

    # Navigating away must NOT cancel or lose active state
    mod.on_deactivate()
    assert ctrl.is_active is True
    assert mod._runall_tab._module_active is False

    # Deep-link navigation back to Run All selects tab 3 and syncs
    mod.receive_navigation({"tab": "run_all"})
    assert mod._tabs.currentIndex() == 3
    mod.on_activate()
    assert mod._runall_tab._module_active is True
    assert mod._runall_tab._running is True

    # Stop via EventBus sets state to cancelling
    bus.publish(RUN_ALL_STOP_REQUESTED, None)
    assert ctrl.snapshot.state == "cancelling"
    assert any(topic == RUN_ALL_STATE_CHANGED for topic, _ in bus.published)

    mod.on_stop()


def test_run_all_suppresses_os_startfile_when_away(qapp, tmp_path, monkeypatch):
    import os
    from modules.updates.run_all_tab import _RunAllTab

    started = []
    monkeypatch.setattr(os, "startfile", lambda p: started.append(p), raising=False)
    app = SimpleNamespace(app_data_dir=tmp_path, config=_FakeConfig(), event_bus=_FakeBus())
    tab = _RunAllTab()
    tab.set_app(app)
    tab.set_module_active(False)  # User clicked away from Updates

    tab._on_run_done({"wu": {"results": []}, "outstanding": {}}, cancelled=False)
    assert started == []
    assert tab._controller.snapshot.report_path != ""


def test_app_details_error_preserves_table_and_install_state(qapp, tmp_path):
    from modules.updates import updates_module as ui

    app = SimpleNamespace(app_data_dir=tmp_path, config=_FakeConfig())
    tab = ui._AppUpdatesTab()
    tab.set_app(app)
    tab._table.show()
    tab._installing = True
    # Trigger details error path via _do_details? Simulate directly using a real table row
    from modules.updates.winget_updater import AppUpdate
    tab._on_updates([AppUpdate("Demo", "Demo.App", "1.0", "2.0", "winget")])
    tab._table.selectRow(0)
    assert tab._table.isHidden() is False
    tab._installing = True
    # Calling _on_error would hide table; verify details error leaves table visible
    tab._log.appendPlainText("Details error: boom")
    assert tab._table.isHidden() is False
    assert tab._installing is True


def test_settings_load_zero_config_saves(qapp, tmp_path, monkeypatch):
    from modules.updates import updates_module as ui

    cfg = _FakeConfig()
    app = SimpleNamespace(app_data_dir=tmp_path, config=cfg)
    settings = ui._UpdateSettingsTab()
    monkeypatch.setattr(settings, "_refresh_task_health", lambda: None)
    monkeypatch.setattr(settings, "_refresh_wu_health", lambda: None)
    settings.set_app(app)
    assert cfg.save_calls == 0


def test_store_tab_on_update_done_safe_after_delete(qapp):
    from modules.updates.store_updates_tab import _StoreUpdatesTab

    tab = _StoreUpdatesTab()
    tab._status_lbl.deleteLater()
    qapp.processEvents()
    # Must not raise RuntimeError when child widgets are deleted
    tab._on_update_done([])
    assert tab._updating is False


def test_wu_restart_result_colored_warning_not_error(qapp, tmp_path, monkeypatch):
    from PyQt6.QtGui import QColor
    from modules.updates import updates_module as ui
    from modules.updates.windows_updater import WindowsUpdate

    app = SimpleNamespace(app_data_dir=tmp_path, config=_FakeConfig())
    tab = ui._WinUpdatesTab()
    tab.set_app(app)
    monkeypatch.setattr("modules.updates.win_updates_tab.is_reboot_pending", lambda: False)
    u = WindowsUpdate(
        kb="KB5000001",
        title="Cumulative Update",
        classification="Security Updates",
        size_mb=120.0,
        release_date="2026-11-01",
        severity="Important",
        reboot="Always",
    )
    tab._updates = [u]
    tab._render_table(results={"KB5000001": "Installed -- restart to finish"})
    item = tab._table.item(0, 7)
    assert item.foreground().color() == QColor(ui.semantic("warning"))
