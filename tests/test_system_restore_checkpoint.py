"""core.system_restore: the throttle bypass and the read-back checkpoint.

`Checkpoint-Computer` can warn and exit 0 with no point made, so a point
counts only when the script's read-back names a new one; and the 24 h
throttle value must go back to exactly what it was (type included).
"""
from __future__ import annotations

import subprocess
import sys
import types

import pytest

import core.system_restore as sr


# --- a fake winreg holding one value ----------------------------------------

class _Reg:
    def __init__(self, value=None, refuse=False, refuse_restore=False):
        self.value = value          # (data, kind) or None for absent
        self.refuse = refuse
        self.refuse_restore = refuse_restore
        self.writes = []

    def module(self):
        w = types.ModuleType("winreg")
        w.HKEY_LOCAL_MACHINE = "HKLM"
        w.KEY_QUERY_VALUE, w.KEY_SET_VALUE, w.REG_DWORD, w.REG_SZ = 1, 2, 4, 1
        reg = self

        class _Key:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def CreateKeyEx(hkey, sub, res, access):
            if reg.refuse:
                raise PermissionError(5, "Access is denied")
            return _Key()

        def OpenKey(hkey, sub, res, access):
            if reg.refuse_restore:
                raise PermissionError(5, "Access is denied")
            return _Key()

        def QueryValueEx(key, name):
            if reg.value is None:
                raise FileNotFoundError(2, "absent")
            return reg.value

        def SetValueEx(key, name, res, kind, data):
            reg.writes.append(("set", data, kind))
            reg.value = (data, kind)

        def DeleteValue(key, name):
            reg.writes.append(("delete",))
            reg.value = None

        for f in (CreateKeyEx, OpenKey, QueryValueEx, SetValueEx, DeleteValue):
            setattr(w, f.__name__, f)
        return w


def _install(monkeypatch, reg):
    monkeypatch.setitem(sys.modules, "winreg", reg.module())


def test_an_existing_value_is_zeroed_then_put_back_with_its_own_type(monkeypatch):
    reg = _Reg(value=("1440", 1))            # REG_SZ, as some tools write it
    _install(monkeypatch, reg)
    before = sr._bypass_frequency_throttle()
    assert before == ("value", "1440", 1)
    assert reg.value == (0, 4)               # throttle off: REG_DWORD 0
    sr._restore_frequency_throttle(before)
    assert reg.value == ("1440", 1)


def test_an_absent_value_is_deleted_again(monkeypatch):
    reg = _Reg(value=None)
    _install(monkeypatch, reg)
    before = sr._bypass_frequency_throttle()
    assert before == ("absent",)
    sr._restore_frequency_throttle(before)
    assert reg.value is None
    assert reg.writes[-1] == ("delete",)


def test_a_refused_key_changes_nothing_and_restores_nothing(monkeypatch):
    reg = _Reg(value=("5", 4), refuse=True)
    _install(monkeypatch, reg)
    assert sr._bypass_frequency_throttle() is None
    sr._restore_frequency_throttle(None)
    assert reg.writes == []


def test_a_refused_restore_is_logged_not_raised(monkeypatch, caplog):
    reg = _Reg(refuse_restore=True)
    _install(monkeypatch, reg)
    sr._restore_frequency_throttle(("absent",))
    assert "left at 0" in caplog.text


# --- _checkpoint -------------------------------------------------------------

@pytest.fixture
def ps(monkeypatch):
    calls = {}
    monkeypatch.setattr(sr, "powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)

    def answer(rc=0, out="", err=""):
        def fake_run(args, **kw):
            calls["args"] = args
            return subprocess.CompletedProcess(args, rc, stdout=out, stderr=err)
        monkeypatch.setattr(sr.subprocess, "run", fake_run)
    calls["answer"] = answer
    return calls


def test_a_read_back_point_counts(ps):
    ps["answer"](0, "RESTORE-POINT-CREATED 41\n")
    ok, out = sr._checkpoint("Before tweaks", 60)
    assert ok is True and "41" in out


def test_a_warning_with_exit_zero_and_no_new_point_does_not_count(ps):
    ps["answer"](2, "WARNING: A new system restore point cannot be created because one "
                    "has already been created within the past 1440 minutes.\n"
                    "RESTORE-POINT-NOT-CREATED\n")
    ok, out = sr._checkpoint("x", 60)
    assert ok is False and "1440" in out


def test_exit_zero_without_the_marker_does_not_count(ps):
    ps["answer"](0, "")
    assert sr._checkpoint("x", 60)[0] is False


def test_a_quote_in_the_description_is_escaped_for_powershell(ps):
    ps["answer"](0, "RESTORE-POINT-CREATED 1")
    sr._checkpoint("Adin's tweaks", 60)
    script = ps["args"][-1]
    assert "-Description 'Adin''s tweaks'" in script
    assert "$_.Description -eq 'Adin''s tweaks'" in script


def test_a_powershell_that_cannot_start_is_a_failure_not_a_crash(ps, monkeypatch):
    def boom(*a, **k):
        raise subprocess.TimeoutExpired("powershell.exe", 60)
    monkeypatch.setattr(sr.subprocess, "run", boom)
    ok, msg = sr._checkpoint("x", 60)
    assert ok is False and "timed out" in msg


def test_create_restore_point_continues_when_enabling_fails(monkeypatch):
    monkeypatch.setattr(sr, "powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)

    def enable_fails(*a, **k):
        raise OSError("no powershell")
    monkeypatch.setattr(sr.subprocess, "run", enable_fails)
    monkeypatch.setattr(sr, "_bypass_frequency_throttle", lambda: None)
    restored = []
    monkeypatch.setattr(sr, "_restore_frequency_throttle", restored.append)
    monkeypatch.setattr(sr, "_checkpoint", lambda d, t: (True, "RESTORE-POINT-CREATED 2"))
    assert sr.create_restore_point("x") == (True, "RESTORE-POINT-CREATED 2")
    assert restored == [None]
