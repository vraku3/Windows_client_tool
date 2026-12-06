"""core.logging_service: where the session log lands, its name, and teardown."""
from __future__ import annotations

import fnmatch
import io
import logging
import os
import sys

import pytest

import core.logging_service as ls
from core.logging_service import LoggingService


@pytest.fixture
def svc_cleanup():
    made = []
    yield made.append
    for svc in made:
        svc.shutdown()


def test_frozen_session_log_sits_beside_the_exe(monkeypatch, tmp_path, svc_cleanup):
    exe_dir = tmp_path / "Apps"
    exe_dir.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe_dir / "WinClientTool-Portable.exe"))
    monkeypatch.setenv("COMPUTERNAME", "VRAKU")
    svc = LoggingService(log_dir=str(tmp_path / "logs"))
    svc_cleanup(svc)
    svc.setup_session_log()
    assert svc.session_log_dir == str(exe_dir)
    logs = [n for n in os.listdir(exe_dir) if n.endswith(".log")]
    assert len(logs) == 1 and fnmatch.fnmatch(logs[0], svc.session_log_glob)
    assert not [n for n in os.listdir(exe_dir) if n.startswith(".wct_write_probe_")]


def test_the_computer_name_is_sanitised_and_the_glob_matches_only_session_logs(
        monkeypatch, tmp_path, svc_cleanup):
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setenv("COMPUTERNAME", "PC 01*[x]")
    svc = LoggingService(log_dir=str(tmp_path))
    svc_cleanup(svc)
    svc.setup_session_log()
    assert svc.session_log_glob.startswith("PC_01__x__")
    for other in ("other.log", "PC_01__x__notes.log", "PC_01__x__2026-12-06_10-00-00.log.bak"):
        assert not fnmatch.fnmatch(other, svc.session_log_glob)
    assert fnmatch.fnmatch("PC_01__x__2026-12-06_10-00-00.log", svc.session_log_glob)


def test_no_log_dir_falls_back_to_appdata(monkeypatch, tmp_path, svc_cleanup):
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setenv("APPDATA", str(tmp_path))
    svc = LoggingService()
    svc_cleanup(svc)
    svc.setup_session_log()
    assert svc.session_log_dir == os.path.join(str(tmp_path), "WindowsTweaker", "logs")


def test_a_session_log_that_cannot_be_opened_is_a_warning_not_a_crash(
        monkeypatch, tmp_path, caplog, svc_cleanup):
    monkeypatch.setattr(sys, "frozen", False, raising=False)

    def refuse(*a, **k):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(ls.logging, "FileHandler", refuse)
    svc = LoggingService(log_dir=str(tmp_path))
    svc_cleanup(svc)
    with caplog.at_level(logging.WARNING):
        svc.setup_session_log()
    assert "Could not create session log" in caplog.text


def test_an_uncreatable_log_dir_is_reported_on_stderr(monkeypatch, tmp_path, capsys, svc_cleanup):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setattr(sys, "stdout", None)        # windowed: no console handler
    svc = LoggingService(log_dir=str(blocker / "logs"))
    svc_cleanup(svc)
    svc.setup()
    assert "Could not create log file handler" in capsys.readouterr().err
    assert svc._handlers == []


def test_console_handler_survives_a_stream_that_cannot_be_reconfigured(
        monkeypatch, tmp_path, svc_cleanup):
    stream = io.StringIO()                          # has no reconfigure()
    monkeypatch.setattr(sys, "stdout", stream)
    svc = LoggingService(log_dir=str(tmp_path), console_level="WARNING")
    svc_cleanup(svc)
    svc.setup()
    logging.getLogger("test.console").warning("to the console")
    assert "to the console" in stream.getvalue()


def test_set_level_changes_file_handlers_only(monkeypatch, tmp_path, svc_cleanup):
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    svc = LoggingService(log_dir=str(tmp_path), log_level="INFO", console_level="WARNING")
    svc_cleanup(svc)
    svc.setup()
    svc.set_level("debug")
    levels = {type(h).__name__: h.level for h in svc._handlers}
    assert levels["_SafeRotatingFileHandler"] == logging.DEBUG
    assert levels["StreamHandler"] == logging.WARNING


def test_shutdown_removes_every_handler_from_the_root(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    svc = LoggingService(log_dir=str(tmp_path))
    svc.setup()
    mine = list(svc._handlers)
    svc.shutdown()
    root = logging.getLogger().handlers
    assert not [h for h in mine if h in root]
    assert svc._handlers == []


def test_unknown_level_names_fall_back_to_defaults():
    svc = LoggingService(log_level="LOUD", console_level="QUIET")
    assert svc._log_level == logging.INFO
    assert svc._console_level == logging.WARNING
    assert svc._max_bytes == LoggingService.MAX_BYTES
