"""Wave 1 verification tests for the Quick Fix module."""

import ast
import builtins
import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from modules.quick_fix import (
    browser_links,
    fix_actions,
    help_text,
    quick_fix_history,
    quick_fix_playbooks,
    quick_fix_scanner,
)
from modules.quick_fix.console_drawer import QuickFixConsoleDrawer
from modules.quick_fix.playbook_card import PlaybookCard
from modules.quick_fix.quick_fix_module import QuickFixModule, _FixCard


QUICK_FIX_DIR = Path(__file__).resolve().parents[1] / "src" / "modules" / "quick_fix"
FORBIDDEN_TOP_LEVEL_IMPORTS = {"pythoncom", "win32com", "win32crypt", "win32service"}


def test_no_top_level_pywin32_imports_in_quick_fix():
    """Smart App Control safety: no top-level pywin32/COM imports in quick_fix."""
    for py_file in sorted(QUICK_FIX_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in FORBIDDEN_TOP_LEVEL_IMPORTS, (
                        f"Top-level import '{alias.name}' found in {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                assert root not in FORBIDDEN_TOP_LEVEL_IMPORTS, (
                    f"Top-level from-import '{node.module}' found in {py_file.name}"
                )


def test_browser_links_sac_oserror_fallback(monkeypatch):
    """_LazyWin32Crypt catches OSError (Smart App Control DLL block) cleanly."""
    lazy = browser_links._LazyWin32Crypt()
    monkeypatch.delitem(sys.modules, "win32crypt", raising=False)
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "win32crypt":
            raise OSError("Smart App Control blocked DLL")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError, match="win32crypt"):
        lazy.CryptUnprotectData(b"dummy")


def test_scanner_unquoted_paths_ignores_svchost(monkeypatch):
    """svchost.exe -k netsvcs must NOT be flagged as an unquoted service path."""
    fake_entries = [
        ("GoodSvchost", r"C:\Windows\System32\svchost.exe -k netsvcs"),
        ("GoodQuoted", r'"C:\Program Files\My App\svc.exe" --run'),
        ("BadUnquoted", r"C:\Program Files\Vulnerable App\service.exe -arg"),
    ]

    class _FakeKey:
        def __init__(self, path=""):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_open_key(_root, subkey, *_args):
        return _FakeKey(subkey)

    def fake_query_info_key(_key):
        return (len(fake_entries), 0, 0)

    def fake_enum_key(_key, idx):
        if idx < len(fake_entries):
            return fake_entries[idx][0]
        raise OSError("end")

    def fake_query_value_ex(key, name):
        if name == "ImagePath":
            svc_name = key.path.rsplit("\\", 1)[-1]
            for s, img in fake_entries:
                if s == svc_name:
                    return img, 1
        raise FileNotFoundError(name)

    monkeypatch.setattr("winreg.OpenKey", fake_open_key)
    monkeypatch.setattr("winreg.QueryInfoKey", fake_query_info_key)
    monkeypatch.setattr("winreg.EnumKey", fake_enum_key)
    monkeypatch.setattr("winreg.QueryValueEx", fake_query_value_ex)

    finding = quick_fix_scanner.check_unquoted_service_paths()
    assert finding is not None
    assert finding.check_id == "unquoted_service_paths"
    assert "1 Unquoted" in finding.title


def test_wu_deep_clean_drops_invalid_flag_and_handles_3010(monkeypatch):
    """wu_deep_clean must not pass /SuppressDefaultActions and must accept 3010."""
    captured = []

    def fake_run(cmd, cb, **kw):
        captured.append((cmd, kw))
        return 3010

    monkeypatch.setattr(fix_actions, "_run_cmd", fake_run)
    logs = []
    fix_actions.begin_tracking()
    try:
        fix_actions.wu_deep_clean(logs.append)
    finally:
        failed = fix_actions.end_tracking()

    assert not failed
    assert len(captured) == 1
    cmd_args, _kw = captured[0]
    assert "/SuppressDefaultActions" not in cmd_args
    assert "/StartComponentCleanup" in cmd_args
    assert any("restart" in line.lower() or "reboot" in line.lower() or "3010" in line for line in logs)


def test_restart_audio_service_order(monkeypatch):
    """Audiosrv must be stopped BEFORE AudioEndpointBuilder and started AFTER."""
    stopped = []
    started = []
    monkeypatch.setattr(fix_actions, "_stop_service", lambda name, cb: stopped.append(name))
    monkeypatch.setattr(fix_actions, "_start_service", lambda name, cb: started.append(name))

    fix_actions.restart_audio_service(lambda _line: None)
    assert stopped == ["Audiosrv", "AudioEndpointBuilder"]
    assert started == ["AudioEndpointBuilder", "Audiosrv"]


def test_enable_tcp_autotuning_tracks_failure(monkeypatch):
    """enable_tcp_autotuning routes through _run_cmd so failures are tracked."""
    def fake_run(cmd, cb, **kw):
        fix_actions._note_failure(f"{' '.join(cmd)} (exit 5)")
        return 5

    monkeypatch.setattr(fix_actions, "_run_cmd", fake_run)
    fix_actions.begin_tracking()
    try:
        fix_actions.enable_tcp_autotuning(lambda _line: None)
    finally:
        failed = fix_actions.end_tracking()

    assert len(failed) == 1
    assert "netsh" in failed[0]


def test_clear_dx_cache_handles_missing_localappdata(monkeypatch):
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    logs = []
    fix_actions.begin_tracking()
    try:
        fix_actions.clear_directx_shader_cache(logs.append)
    finally:
        failed = fix_actions.end_tracking()
    assert any("LOCALAPPDATA" in line for line in logs)
    assert len(failed) == 1


def test_all_actions_unique_keys_and_help_text_coverage():
    keys = [a.key for a in fix_actions.ALL_ACTIONS]
    assert len(keys) == len(set(keys)), "Duplicate FixAction keys found"
    missing_help = [k for k in keys if k not in help_text.ACTIONS]
    assert not missing_help, f"Missing help_text.ACTIONS entries: {missing_help}"


def test_all_playbook_action_keys_exist():
    valid_keys = {a.key for a in fix_actions.ALL_ACTIONS}
    for pb in quick_fix_playbooks.PLAYBOOKS:
        for ak in pb.action_keys:
            assert ak in valid_keys, f"Playbook '{pb.key}' references unknown action '{ak}'"


def test_playbook_skips_blocked_precondition(monkeypatch):
    blocked_action = fix_actions.FixAction(
        key="blocked_step",
        title="Blocked Step",
        description="Should be skipped",
        category="Test",
        fn=MagicMock(),
        precondition=lambda: "Not applicable on this PC",
    )
    monkeypatch.setattr(quick_fix_playbooks, "ALL_ACTIONS", [blocked_action])
    pb = quick_fix_playbooks.Playbook(
        key="pb_precond",
        title="Precond PB",
        description="Test precondition skip",
        category="Test",
        icon="🧪",
        action_keys=["blocked_step"],
    )
    logs = []
    res = quick_fix_playbooks.run_playbook(pb, output_cb=logs.append)
    assert res.success is True
    assert not blocked_action.fn.called
    assert any("Skipped" in line for line in logs)


def test_history_corrupt_non_list_and_concurrent_writes(tmp_path, monkeypatch):
    hist_file = tmp_path / "quick_fix_history.json"
    monkeypatch.setattr(quick_fix_history, "_history_path", lambda: hist_file)

    # Non-list JSON root recovers cleanly
    hist_file.write_text('{"corrupt": true}', encoding="utf-8")
    assert quick_fix_history.recent() == []

    # Concurrent multi-threaded writes
    errors = []

    def writer(idx):
        try:
            for j in range(5):
                quick_fix_history.record(f"Action-{idx}-{j}", "ok")
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    raw = json.loads(hist_file.read_text(encoding="utf-8"))
    assert isinstance(raw, list)
    assert len(raw) == 20


def test_console_drawer_copy_cap_and_concurrent_timers(qapp):
    drawer = QuickFixConsoleDrawer()
    try:
        assert drawer.objectName() == "card"
        assert drawer._text_edit.maximumBlockCount() == 5000
        assert drawer._copy_btn.text() == "Copy"
        assert drawer._save_btn.text() == "Save Log…"

        drawer.notify_start("Action A")
        drawer.notify_start("Action B")
        assert "Action A" in drawer._start_times
        assert "Action B" in drawer._start_times

        drawer.notify_complete("Action A", True, "")
        assert "Action A" not in drawer._start_times
        assert "Action B" in drawer._start_times

        drawer.notify_complete("Action B", False, "boom")
        assert "Action B" not in drawer._start_times
    finally:
        drawer.deleteLater()


def test_playbook_card_ui_and_stale_worker_guard(qapp, tmp_path, monkeypatch):
    hist_file = tmp_path / "qf_pb_hist.json"
    monkeypatch.setattr(quick_fix_history, "_history_path", lambda: hist_file)
    pb = quick_fix_playbooks.PLAYBOOKS[0]
    card = PlaybookCard(pb)
    try:
        assert card.objectName() == "card"
        assert card._run_btn.objectName() == "accentButton"
        assert card._cancel_btn.objectName() == "dangerButton"
        assert card._restore_chk.isChecked() is pb.reboot_required

        # Stale worker callback is ignored
        card._running = True
        card._worker = object()
        card._on_done(object(), quick_fix_playbooks.PlaybookResult(pb.key, True, 1, 1))
        assert card._running is True  # ignored!

        # Matching worker finishes cleanly and emits history_changed
        changed = []
        card.history_changed.connect(lambda: changed.append(True))
        w = card._worker
        card._on_done(w, quick_fix_playbooks.PlaybookResult(pb.key, True, 1, 1))
        assert card._running is False
        assert changed == [True]
        assert len(quick_fix_history.recent()) == 1
    finally:
        card.deleteLater()


def test_fix_card_inline_cancel_and_history_signal(qapp, tmp_path, monkeypatch):
    hist_file = tmp_path / "qf_card_hist.json"
    monkeypatch.setattr(quick_fix_history, "_history_path", lambda: hist_file)

    action = fix_actions.FixAction(
        key="dummy_fix",
        title="Dummy Fix",
        description="Test card",
        category="System Repairs",
        fn=lambda cb: cb("hello"),
    )
    card = _FixCard(action)
    try:
        assert card.objectName() == "card"
        assert card._output.maximumBlockCount() == 2000
        assert card._cancel_btn.objectName() == "dangerButton"
        assert card._cancel_btn.isHidden()

        # Simulate running and cancelling
        card._running = True
        card._worker = MagicMock()
        changed = []
        card.history_changed.connect(lambda: changed.append(True))
        card.cancel()
        assert not card.is_running()
        assert changed == [True]
        assert quick_fix_history.recent()[0]["outcome"] == "cancelled"
    finally:
        card.deleteLater()


def test_quick_fix_module_chips_clear_filters_scan_and_active_op(qapp):
    mod = QuickFixModule()
    mod.on_start(SimpleNamespace(thread_pool=None))
    widget = mod.create_widget()
    try:
        # New chips exist with filterChip objectName
        assert "Performance" in mod._filter_chips
        assert "Web links" in mod._filter_chips
        assert mod._filter_chips["Performance"].objectName() == "filterChip"

        # Filtering to an empty combination and triggering _clear_filters resets BOTH search and category
        mod._on_chip_clicked("Print")
        mod._search.setText("nonexistent_xyz_term")
        assert not mod._filter_empty.isHidden()
        mod._clear_filters()
        assert mod._selected_category == "All"
        assert mod._search.text() == ""
        assert mod._filter_chips["All"].isChecked()

        # has_active_operation reports idle vs active
        assert mod.has_active_operation() is None
        mod._playbook_cards[0]._running = True
        assert "Playbook:" in (mod.has_active_operation() or "")
        mod._playbook_cards[0]._running = False
        assert mod.has_active_operation() is None

        # run_preflight_scan safely handles app.thread_pool = None and double-start guard
        started = []
        fake_pool = SimpleNamespace(start=lambda w: started.append(w))
        mod.app = SimpleNamespace(thread_pool=fake_pool)
        mod.run_preflight_scan()
        mod.run_preflight_scan()  # ignored while scan is active
        assert len(started) == 1
        mod._on_scan_error("mock error", worker=started[0])
        assert mod._scan_worker is None
    finally:
        widget.deleteLater()
