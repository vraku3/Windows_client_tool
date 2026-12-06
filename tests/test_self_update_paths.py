"""core.self_update: which build may replace itself, and starting the helper."""
from __future__ import annotations

import os
import sys
from types import SimpleNamespace as NS

import pytest

from core import self_update as su


@pytest.fixture
def frozen(monkeypatch, tmp_path):
    """Pretend to be a frozen build: exe in tmp_path/app, _MEIPASS elsewhere."""
    app = tmp_path / "app"
    app.mkdir()
    exe = app / "WinClientTool-Portable.exe"
    exe.write_bytes(b"MZ")
    mei = tmp_path / "_MEI1234"
    mei.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(mei), raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    return NS(app=app, exe=exe, mei=mei)


def test_the_portable_onefile_exe_is_found(frozen):
    assert su.running_exe() == os.path.abspath(str(frozen.exe))
    assert su.can_self_update() == (True, "")


def test_the_onedir_build_is_not_self_updated(frozen, monkeypatch):
    (frozen.app / "_internal").mkdir()
    assert su.running_exe() is None
    ok, why = su.can_self_update()
    assert ok is False and "onedir" in why


def test_onedir_where_meipass_is_the_exe_folder(frozen, monkeypatch):
    monkeypatch.setattr(sys, "_MEIPASS", str(frozen.app))
    assert su.running_exe() is None


def test_an_unwritable_folder_is_refused_with_its_name(frozen, monkeypatch):
    monkeypatch.setattr(su.os, "access", lambda path, mode: False)
    ok, why = su.can_self_update()
    assert ok is False and str(frozen.app) in why


def test_a_release_without_the_exe_is_refused(tmp_path):
    result = NS(latest_version="9.9.9", assets={})
    with pytest.raises(su.UpdateRefused, match="has no"):
        su.download_verified(result, "o/r", str(tmp_path))


@pytest.mark.parametrize("text", ["", "not a hash", "a" * 64 + "  some-other-file.exe"])
def test_an_unreadable_checksum_file_is_refused(text):
    with pytest.raises(su.UpdateRefused):
        su.parse_sha256(text)


def test_a_star_binary_marker_is_accepted():
    h = "B" * 64
    assert su.parse_sha256(f"{h} *{su.EXE_ASSET}") == h.lower()


def test_launch_swap_refuses_outside_the_portable_exe(monkeypatch):
    monkeypatch.setattr(su, "running_exe", lambda: None)
    with pytest.raises(su.UpdateRefused):
        su.launch_swap("new.exe", "1.2.3", "logs")


def test_launch_swap_writes_the_helper_and_starts_it_detached(monkeypatch, tmp_path):
    exe = str(tmp_path / "WinClientTool-Portable.exe")
    monkeypatch.setattr(su, "running_exe", lambda: exe)
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setattr(su.tempfile, "tempdir", str(tmp_path))
    started = {}

    def fake_popen(args, **kw):
        started["args"], started["kw"] = args, kw
        return NS(pid=1)
    monkeypatch.setattr(su.subprocess, "Popen", fake_popen)

    log = su.launch_swap(exe + ".download", "1.2.3", str(tmp_path))
    assert log == os.path.join(str(tmp_path), "self_update.log")
    args = started["args"]
    assert args[0].endswith(os.path.join("WindowsPowerShell", "v1.0", "powershell.exe"))
    assert args[1:5] == ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]
    script_path = args[5]
    with open(script_path, encoding="utf-8-sig") as f:
        script = f.read()
    assert f"Wait-Process -Id {os.getpid()}" in script
    assert "update to 1.2.3" in script
    assert "WinClientTool-Portable.previous.exe" in script
    # detached, own process group, no window
    assert started["kw"]["creationflags"] == 0x00000008 | 0x00000200 | 0x08000000


def test_a_version_string_cannot_inject_into_the_helper():
    script = su.helper_script(r"C:\a.exe", r"C:\a.new", 1, "1.0'; Remove-Item C:\\ #", r"C:\l.log")
    assert "Remove-Item C:" not in script
    assert "update to 1.0Remove-ItemC" in script
