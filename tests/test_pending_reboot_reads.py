"""core.pending_reboot: the registry reads, owner naming and shutdown calls.

Headless: winreg and subprocess are faked. The rule: a refused read is
"unreadable" (None), never "nothing pending" ([] / False).
"""
from __future__ import annotations

import subprocess
import sys
import types

import pytest

import core.pending_reboot as pr


def _winreg(values=None, open_error=None, query_error=None):
    """values: value name -> list of strings (REG_MULTI_SZ)."""
    w = types.ModuleType("winreg")
    w.HKEY_LOCAL_MACHINE = "HKLM"
    values = values or {}

    class _Key:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(hkey, path, *a):
        if open_error is not None:
            raise open_error
        return _Key()

    def QueryValueEx(key, name):
        if query_error is not None:
            raise query_error
        if name not in values:
            raise FileNotFoundError(2, "absent")
        return values[name], 7

    w.OpenKey, w.QueryValueEx, w.CloseKey = OpenKey, QueryValueEx, lambda k: None
    return w


def test_both_rename_values_are_read_and_paired(monkeypatch):
    monkeypatch.setitem(sys.modules, "winreg", _winreg({
        "PendingFileRenameOperations": [r"\??\C:\Program Files\Microsoft OneDrive\old", ""],
        "PendingFileRenameOperations2": [r"*1\??\C:\x\new.dll", r"!\??\C:\x\in_use.dll"],
    }))
    ops = pr.read_operations()
    assert [op.kind for op in ops] == [pr.DELETE, pr.REPLACE]
    assert ops[0].owner == "OneDrive"
    assert ops[1].path == r"C:\x\new.dll"


def test_no_rename_values_is_an_empty_list(monkeypatch):
    monkeypatch.setitem(sys.modules, "winreg", _winreg({}))
    assert pr.read_operations() == []


def test_a_missing_session_manager_key_is_an_empty_list(monkeypatch):
    monkeypatch.setitem(sys.modules, "winreg", _winreg(open_error=FileNotFoundError(2, "x")))
    assert pr.read_operations() == []


def test_a_refused_key_is_none_not_empty(monkeypatch):
    monkeypatch.setitem(sys.modules, "winreg", _winreg(open_error=PermissionError(5, "denied")))
    assert pr.read_operations() is None


def test_a_refused_value_is_none_not_empty(monkeypatch):
    monkeypatch.setitem(sys.modules, "winreg", _winreg(query_error=PermissionError(5, "denied")))
    assert pr.read_operations() is None


@pytest.mark.parametrize("error, expected", [
    (None, True), (FileNotFoundError(2, "x"), False), (PermissionError(5, "denied"), None),
])
def test_key_present_tells_absent_from_refused(monkeypatch, error, expected):
    monkeypatch.setitem(sys.modules, "winreg", _winreg(open_error=error))
    assert pr.key_present(pr.REBOOT_KEYS[0][0]) is expected


def test_a_refused_marker_key_is_listed_as_unreadable():
    result = pr.check(key_exists=lambda p: None, operations=lambda: [])
    assert result.needed is False
    assert result.unreadable == ["RebootPending", "RebootRequired"]


@pytest.mark.parametrize("path, owner", [
    (r"C:\Program Files\Contoso\App\x.dll", "Contoso"),
    (r"C:\Program Files (x86)\Fabrikam\y.exe", "Fabrikam"),
    (r"C:\ProgramData\Tailspin\cache.bin", "Tailspin"),
    (r"C:\Windows\System32\drivers\x.sys", "Windows"),
    (r"D:\Tools\z.exe", "Tools"),
    ("lonely", "lonely"),
])
def test_owner_names_the_program_folder(path, owner):
    assert pr.owner_of(path) == owner


def test_housekeeping_text_names_owners_and_count():
    ops = pr.parse_operations([
        r"\??\C:\Program Files\Microsoft OneDrive\a", "",
        r"\??\C:\Program Files (x86)\Microsoft\Edge\Application\old_msedge.exe", "",
    ])
    assert pr.housekeeping_text([]) == ""
    text = pr.housekeeping_text(ops)
    assert text.startswith("Microsoft Edge, OneDrive: 2 leftover file(s)")


def test_a_single_string_value_is_one_entry():
    assert pr.parse_operations(r"\??\C:\a.tmp")[0].kind == pr.DELETE


# --- shutdown /a and /r ------------------------------------------------------

@pytest.fixture
def shutdown(monkeypatch):
    seen = {}
    monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)

    def set_answer(rc=0, out="", err="", raises=None):
        def fake_run(args, **kw):
            seen["args"] = args
            if raises is not None:
                raise raises
            return subprocess.CompletedProcess(args, rc, stdout=out, stderr=err)
        monkeypatch.setattr(pr.subprocess, "run", fake_run)
    seen["answer"] = set_answer
    return seen


def test_cancel_restart_ok(shutdown):
    shutdown["answer"](0)
    assert pr.cancel_restart() == (True, "Scheduled restart cancelled.")
    assert shutdown["args"] == ["shutdown", "/a"]


def test_cancel_with_nothing_scheduled_reports_windows_words(shutdown):
    shutdown["answer"](1116, "", "Unable to abort the system shutdown because no shutdown was in progress.(1116)")
    ok, msg = pr.cancel_restart()
    assert ok is False and "no shutdown was in progress" in msg


def test_cancel_with_no_words_reports_the_exit_code(shutdown):
    shutdown["answer"](5)
    assert pr.cancel_restart() == (False, "shutdown /a exited 5")


def test_cancel_that_cannot_run_is_reported(shutdown):
    shutdown["answer"](raises=OSError("no shutdown.exe"))
    assert pr.cancel_restart() == (False, "no shutdown.exe")


def test_restart_now_passes_the_delay_and_a_reason(shutdown):
    shutdown["answer"](0)
    ok, msg = pr.restart_now(60)
    assert ok is True and "60 seconds" in msg
    args = shutdown["args"]
    assert args[:4] == ["shutdown", "/r", "/t", "60"]
    assert "/d" in args and "/c" in args


def test_restart_now_refused_reports_the_reason(shutdown):
    shutdown["answer"](5, "", "Access is denied.(5)\n")
    assert pr.restart_now() == (False, "Access is denied.(5)")


def test_restart_now_timeout_is_reported(shutdown):
    shutdown["answer"](raises=subprocess.TimeoutExpired("shutdown", 30))
    ok, msg = pr.restart_now()
    assert ok is False and "timed out" in msg
