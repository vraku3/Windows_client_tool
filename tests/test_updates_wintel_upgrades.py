"""Wave 2 unit tests for Wintel engine fixes & upgrades."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace


def test_wu_error_codes_expanded():
    from core.wu_error_codes import decode_wu_error

    assert "busy" in decode_wu_error(0x80240016).casefold()
    assert "busy" in decode_wu_error(0x80240025).casefold()
    assert "criteria" in decode_wu_error(0x80240032).casefold()
    assert "incompatible" in decode_wu_error(0x800F0923).casefold()
    assert "disabled" in decode_wu_error(0x80070422).casefold()
    assert "already in progress" in decode_wu_error(0x80070652).casefold()


def test_dism_3010_is_reboot_required_not_failed(monkeypatch):
    import subprocess
    from core import pending_reboot
    from modules.updates import stage_runners

    monkeypatch.setattr(pending_reboot, "check", lambda: SimpleNamespace(needed=False))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=3010, stdout="Success\n", stderr=""),
    )
    logs = []
    res = stage_runners.run_dism_stage(None, logs.append, lambda: False)
    assert res["returncode"] == 3010
    assert res["reboot_required"] is True
    assert "error" not in res
    assert stage_runners.stage_failures("dism", res) == []


def test_wu_repair_stops_usosvc_dosvc_locale_safe_and_restarts(tmp_path):
    from modules.updates import wu_repair

    (tmp_path / "SoftwareDistribution").mkdir()
    (tmp_path / "System32" / "catroot2").mkdir(parents=True)

    calls = []

    def fake_sc(args):
        calls.append(tuple(args))
        if args[0] == "stop":
            return 0, ""
        if args[0] == "query":
            # Non-English Windows output with numeric state 1 (SERVICE_STOPPED)
            return 0, "ZUSTAND            : 1  BEENDET\n"
        if args[0] == "start":
            return 0, ""
        return 0, ""

    res = wu_repair.reset_wu_cache(sysroot=str(tmp_path), sc_runner=fake_sc, wait_secs=1.0)
    assert res.ok is True
    assert ("stop", "UsoSvc") in calls
    assert ("stop", "dosvc") in calls
    assert ("start", "UsoSvc") in calls
    assert ("start", "dosvc") in calls
    assert len(res.renamed) == 2


def test_update_pause_filters_expired_timestamp_and_uses_wow64():
    from modules.updates import update_pause

    seen_flags = []

    class _FakeReg:
        HKEY_LOCAL_MACHINE = 1
        KEY_READ = 0x20019
        KEY_SET_VALUE = 0x0002
        KEY_WOW64_64KEY = 0x0100
        REG_SZ = 1

        def __init__(self, expiry: str):
            self._expiry = expiry

        def OpenKey(self, root, subkey, res, sam):
            seen_flags.append(sam)
            return "HANDLE"

        def QueryValueEx(self, handle, name):
            return self._expiry, self.REG_SZ

        def CloseKey(self, handle):
            pass

    now = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    past = (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    future = (now + timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

    val_past, err_past = update_pause.read_pause(reg=_FakeReg(past), active_only=True, now=now)
    assert val_past is None and err_past == ""
    assert seen_flags[-1] & _FakeReg.KEY_WOW64_64KEY

    val_future, err_future = update_pause.read_pause(reg=_FakeReg(future), active_only=True, now=now)
    assert val_future == future and err_future == ""


def test_winget_install_all_updates_never_passes_is_cancelled_to_taskkill(monkeypatch):
    from modules.updates import winget_updater

    seen = {}

    def fake_run(args, output_cb=None, is_cancelled=None, **kw):
        seen["args"] = args
        seen["is_cancelled"] = is_cancelled
        return ""

    monkeypatch.setattr(winget_updater, "_run_winget", fake_run)
    winget_updater.install_all_updates(lambda _l: None, is_cancelled=lambda: False)
    assert seen["is_cancelled"] is None


def test_reboot_preflight_environment_warnings():
    from modules.updates.reboot_preflight import RebootPreflight

    pf = RebootPreflight(reasons=[], on_battery=True, battery_pct=35, msi_busy=True)
    warns = pf.environment_warnings()
    assert any("battery (35%)" in w for w in warns)
    assert any("MSI" in w for w in warns)
