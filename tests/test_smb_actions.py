"""Unit tests for src/modules/shared_resources/smb_actions.py."""
from __future__ import annotations

import builtins
import json
import os
import subprocess
import winreg
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modules.shared_resources import smb_actions


def _completed(returncode: int = 0, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


# ---------------------------------------------------------------------------
# Codebase safety invariants
# ---------------------------------------------------------------------------

def test_smb_actions_is_qt_free_and_constrained_language_safe():
    src_path = Path(smb_actions.__file__)
    text = src_path.read_text(encoding="utf-8")
    assert "PyQt6" not in text
    assert "pythoncom" not in text
    assert "Add-Type" not in text


def test_action_result_dataclass_defaults():
    res = smb_actions.SmbActionResult(True, "ok")
    assert res.ok is True
    assert res.message == "ok"
    assert res.details == ""


# ---------------------------------------------------------------------------
# create_local_share / delete_local_share
# ---------------------------------------------------------------------------

def test_create_local_share_full_options():
    with patch.object(smb_actions.subprocess, "run", return_value=_completed(0, "Shared successfully.")) as mock_run:
        res = smb_actions.create_local_share(
            name="Media",
            path=r"D:\Media",
            read_users=["Guests", "Alice"],
            full_users=["Administrators"],
            remark="Home media library",
        )
    assert res.ok is True
    assert "Media" in res.message
    argv = mock_run.call_args[0][0]
    assert argv[1:3] == ["share", r"Media=D:\Media"]
    assert "/GRANT:Guests,READ" in argv
    assert "/GRANT:Alice,READ" in argv
    assert "/GRANT:Administrators,FULL" in argv
    assert "/REMARK:Home media library" in argv


@pytest.mark.parametrize("bad_name", ["", "   ", "bad=name", r"bad\name", "bad/name", "bad\nname"])
def test_create_local_share_rejects_invalid_name(bad_name):
    with patch.object(smb_actions.subprocess, "run") as mock_run:
        res = smb_actions.create_local_share(bad_name, r"C:\Temp")
    assert res.ok is False
    mock_run.assert_not_called()


def test_create_local_share_rejects_invalid_path_and_user():
    with patch.object(smb_actions.subprocess, "run") as mock_run:
        assert smb_actions.create_local_share("Docs", "").ok is False
        assert smb_actions.create_local_share("Docs", r"C:\Docs", read_users=["bad,user"]).ok is False
        assert smb_actions.create_local_share("Docs", r"C:\Docs", full_users=["bad,user"]).ok is False
    mock_run.assert_not_called()


def test_create_local_share_propagates_net_error():
    with patch.object(smb_actions.subprocess, "run", return_value=_completed(2, "", "System error 5")):
        res = smb_actions.create_local_share("Docs", r"C:\Docs")
    assert res.ok is False
    assert "System error 5" in res.details


@pytest.mark.parametrize("admin_share", ["IPC$", "ipc$", "ADMIN$", "C$", "D$", "Custom$"])
def test_delete_local_share_refuses_admin_shares_by_default(admin_share):
    with patch.object(smb_actions.subprocess, "run") as mock_run:
        res = smb_actions.delete_local_share(admin_share)
    assert res.ok is False
    assert "Refusing" in res.message
    mock_run.assert_not_called()


def test_delete_local_share_allows_admin_when_explicitly_permitted():
    with patch.object(smb_actions.subprocess, "run", return_value=_completed(0, "Deleted.")) as mock_run:
        res = smb_actions.delete_local_share("C$", allow_admin=True)
    assert res.ok is True
    argv = mock_run.call_args[0][0]
    assert argv[1:] == ["share", "C$", "/delete", "/y"]


def test_delete_local_share_normal_share():
    with patch.object(smb_actions.subprocess, "run", return_value=_completed(0, "Docs was deleted.")) as mock_run:
        res = smb_actions.delete_local_share("Docs")
    assert res.ok is True
    argv = mock_run.call_args[0][0]
    assert argv[1:] == ["share", "Docs", "/delete", "/y"]


# ---------------------------------------------------------------------------
# harden_smb_server
# ---------------------------------------------------------------------------

def test_harden_smb_server_success():
    fake_key = MagicMock()
    fake_key.__enter__.return_value = fake_key
    fake_key.__exit__.return_value = False

    with (
        patch.object(smb_actions, "powershell_exe", return_value=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
        patch.object(smb_actions.subprocess, "run", return_value=_completed(0)) as mock_run,
        patch.object(smb_actions.winreg, "CreateKeyEx", return_value=fake_key) as mock_create,
        patch.object(smb_actions.winreg, "SetValueEx") as mock_set,
    ):
        res = smb_actions.harden_smb_server()

    assert res.ok is True
    ps_cmd = mock_run.call_args[0][0][-1]
    assert "Set-SmbServerConfiguration" in ps_cmd
    assert "-EnableSMB1Protocol $false" in ps_cmd
    assert "-RequireSecuritySignature $true" in ps_cmd
    assert "-EncryptData $true" in ps_cmd
    assert "Add-Type" not in ps_cmd

    mock_create.assert_called_once_with(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
        0,
        winreg.KEY_SET_VALUE,
    )
    mock_set.assert_called_once_with(
        fake_key, "AllowInsecureGuestAuth", 0, winreg.REG_DWORD, 0
    )


def test_harden_smb_server_handles_winreg_permission_error():
    with (
        patch.object(smb_actions, "powershell_exe", return_value="powershell.exe"),
        patch.object(smb_actions.subprocess, "run", return_value=_completed(0)),
        patch.object(smb_actions.winreg, "CreateKeyEx", side_effect=PermissionError("Access denied")),
    ):
        res = smb_actions.harden_smb_server()

    assert res.ok is False
    assert "AllowInsecureGuestAuth" in res.details
    assert "Access denied" in res.details


def test_harden_smb_server_handles_constrained_language_error():
    fake_key = MagicMock()
    fake_key.__enter__.return_value = fake_key
    fake_key.__exit__.return_value = False

    with (
        patch.object(smb_actions, "powershell_exe", return_value="powershell.exe"),
        patch.object(
            smb_actions.subprocess,
            "run",
            return_value=_completed(1, "", "PSSecurityException: ConstrainedLanguage"),
        ),
        patch.object(smb_actions.winreg, "CreateKeyEx", return_value=fake_key),
        patch.object(smb_actions.winreg, "SetValueEx"),
    ):
        res = smb_actions.harden_smb_server()

    assert res.ok is False
    assert "ConstrainedLanguage" in res.details


# ---------------------------------------------------------------------------
# map_network_drive / disconnect_network_drive
# ---------------------------------------------------------------------------

def test_map_network_drive_with_credentials_and_persistence():
    with patch.object(smb_actions.subprocess, "run", return_value=_completed(0, "The command completed successfully.")) as mock_run:
        res = smb_actions.map_network_drive(
            letter="z",
            unc_path=r"\\nas01\backups",
            username="nasuser",
            password="SuperSecretPassword!",
            persistent=False,
        )
    assert res.ok is True
    assert "Z:" in res.message
    argv = mock_run.call_args[0][0]
    assert argv[1:] == [
        "use",
        "Z:",
        r"\\nas01\backups",
        "SuperSecretPassword!",
        "/user:nasuser",
        "/persistent:no",
    ]


def test_map_network_drive_redacts_password_in_errors():
    secret = "MySecretPass123"
    with patch.object(
        smb_actions.subprocess,
        "run",
        return_value=_completed(2, "", f"Failed auth with {secret}"),
    ):
        res = smb_actions.map_network_drive("Y:", r"\\nas01\media", username="u", password=secret)
    assert res.ok is False
    assert secret not in res.details
    assert "***" in res.details


@pytest.mark.parametrize("letter,unc", [("", r"\\a\b"), ("ZZ", r"\\a\b"), ("1:", r"\\a\b"), ("Z:", r"C:\local"), ("Z:", r"\\hostonly")])
def test_map_network_drive_rejects_invalid_inputs(letter, unc):
    with patch.object(smb_actions.subprocess, "run") as mock_run:
        res = smb_actions.map_network_drive(letter, unc)
    assert res.ok is False
    mock_run.assert_not_called()


def test_disconnect_network_drive_normal_and_force():
    with patch.object(smb_actions.subprocess, "run", return_value=_completed(0)) as mock_run:
        r1 = smb_actions.disconnect_network_drive("z", force=False)
        r2 = smb_actions.disconnect_network_drive("Z:", force=True)
    assert r1.ok is True
    assert r2.ok is True
    assert mock_run.call_args_list[0][0][0][1:] == ["use", "Z:", "/delete"]
    assert mock_run.call_args_list[1][0][0][1:] == ["use", "Z:", "/delete", "/y"]


def test_disconnect_network_drive_invalid_letter():
    with patch.object(smb_actions.subprocess, "run") as mock_run:
        res = smb_actions.disconnect_network_drive("invalid")
    assert res.ok is False
    mock_run.assert_not_called()


# ---------------------------------------------------------------------------
# close_open_smb_file / close_smb_session
# ---------------------------------------------------------------------------

def test_close_open_smb_file_valid():
    with (
        patch.object(smb_actions, "powershell_exe", return_value="powershell.exe"),
        patch.object(smb_actions.subprocess, "run", return_value=_completed(0)) as mock_run,
    ):
        res = smb_actions.close_open_smb_file("123456789")
    assert res.ok is True
    cmd = mock_run.call_args[0][0][-1]
    assert "Close-SmbOpenFile -FileId 123456789 -Force" in cmd


def test_close_smb_session_valid():
    with (
        patch.object(smb_actions, "powershell_exe", return_value="powershell.exe"),
        patch.object(smb_actions.subprocess, "run", return_value=_completed(0)) as mock_run,
    ):
        res = smb_actions.close_smb_session("987654321")
    assert res.ok is True
    cmd = mock_run.call_args[0][0][-1]
    assert "Close-SmbSession -SessionId 987654321 -Force" in cmd


@pytest.mark.parametrize("bad_id", ["", "   ", "abc", "123; calc.exe", "-5", "12.3"])
def test_close_smb_rejects_non_numeric_ids(bad_id):
    with patch.object(smb_actions.subprocess, "run") as mock_run:
        assert smb_actions.close_open_smb_file(bad_id).ok is False
        assert smb_actions.close_smb_session(bad_id).ok is False
    mock_run.assert_not_called()


# ---------------------------------------------------------------------------
# toggle_network_discovery_services
# ---------------------------------------------------------------------------

def test_toggle_network_discovery_enable_handles_already_running():
    def fake_run(argv, **kwargs):
        if argv[1] == "start" and argv[2] == "SSDPSRV":
            return _completed(1056, "An instance of the service is already running.")
        return _completed(0, "SUCCESS")

    with patch.object(smb_actions.subprocess, "run", side_effect=fake_run) as mock_run:
        res = smb_actions.toggle_network_discovery_services(True)

    assert res.ok is True
    assert mock_run.call_count == 8  # 4 services * (config + start)
    for svc in ("FDResPub", "fdPHost", "SSDPSRV", "upnphost"):
        assert svc in res.details
    assert "already running" in res.details


def test_toggle_network_discovery_disable_handles_already_stopped():
    def fake_run(argv, **kwargs):
        if argv[1] == "stop" and argv[2] == "upnphost":
            return _completed(1062, "The service has not been started.")
        return _completed(0, "SUCCESS")

    with patch.object(smb_actions.subprocess, "run", side_effect=fake_run) as mock_run:
        res = smb_actions.toggle_network_discovery_services(False)

    assert res.ok is True
    assert mock_run.call_count == 8  # 4 services * (stop + config)
    assert "already stopped" in res.details


def test_toggle_network_discovery_reports_partial_failure():
    def fake_run(argv, **kwargs):
        if argv[2] == "FDResPub":
            return _completed(5, "", "Access is denied.")
        return _completed(0, "SUCCESS")

    with patch.object(smb_actions.subprocess, "run", side_effect=fake_run):
        res = smb_actions.toggle_network_discovery_services(True)

    assert res.ok is False
    assert "FDResPub" in res.details


# ---------------------------------------------------------------------------
# get_smb_multichannel_and_compression / set_smb_multichannel
# ---------------------------------------------------------------------------

def test_get_smb_multichannel_and_compression_success():
    payload = json.dumps({
        "server_multichannel": True,
        "client_multichannel": True,
        "disable_compression": False,
    })
    with (
        patch.object(smb_actions, "powershell_exe", return_value="powershell.exe"),
        patch.object(smb_actions.subprocess, "run", return_value=_completed(0, payload)),
    ):
        info = smb_actions.get_smb_multichannel_and_compression()

    assert info["ok"] is True
    assert info["server_multichannel"] is True
    assert info["client_multichannel"] is True
    assert info["disable_compression"] is False
    assert info["compression_enabled"] is True
    assert info["error"] == ""


def test_get_smb_multichannel_handles_missing_compression_property():
    payload = json.dumps({
        "server_multichannel": False,
        "client_multichannel": True,
        "disable_compression": None,
    })
    with (
        patch.object(smb_actions, "powershell_exe", return_value="powershell.exe"),
        patch.object(smb_actions.subprocess, "run", return_value=_completed(0, payload)),
    ):
        info = smb_actions.get_smb_multichannel_and_compression()

    assert info["ok"] is True
    assert info["server_multichannel"] is False
    assert info["client_multichannel"] is True
    assert info["disable_compression"] is None
    assert info["compression_enabled"] is None


def test_get_smb_multichannel_handles_bad_json():
    with (
        patch.object(smb_actions, "powershell_exe", return_value="powershell.exe"),
        patch.object(smb_actions.subprocess, "run", return_value=_completed(0, "not-json")),
    ):
        info = smb_actions.get_smb_multichannel_and_compression()
    assert info["ok"] is False
    assert "Invalid JSON" in info["error"]


@pytest.mark.parametrize("enable,expected_flag", [(True, "$true"), (False, "$false")])
def test_set_smb_multichannel(enable, expected_flag):
    with (
        patch.object(smb_actions, "powershell_exe", return_value="powershell.exe"),
        patch.object(smb_actions.subprocess, "run", return_value=_completed(0)) as mock_run,
    ):
        res = smb_actions.set_smb_multichannel(enable)
    assert res.ok is True
    cmd = mock_run.call_args[0][0][-1]
    assert f"Set-SmbServerConfiguration -EnableMultiChannel {expected_flag} -Force" in cmd
    assert f"Set-SmbClientConfiguration -EnableMultiChannel {expected_flag} -Force" in cmd


# ---------------------------------------------------------------------------
# benchmark_share_throughput (real temp directory)
# ---------------------------------------------------------------------------

def test_benchmark_share_throughput_real_temp_dir(tmp_path):
    ok, metrics, msg = smb_actions.benchmark_share_throughput(str(tmp_path), size_mb=2)
    assert ok is True
    assert metrics["size_mb"] == 2
    assert metrics["path"] == str(tmp_path)
    assert metrics["write_mbps"] > 0
    assert metrics["read_mbps"] > 0
    assert "Write" in msg and "Read" in msg
    # Temp file must be cleaned up
    assert list(tmp_path.iterdir()) == []


def test_benchmark_share_throughput_invalid_args(tmp_path):
    ok1, m1, _ = smb_actions.benchmark_share_throughput(str(tmp_path / "does_not_exist"), size_mb=1)
    assert ok1 is False and m1 == {}

    ok2, m2, _ = smb_actions.benchmark_share_throughput(str(tmp_path), size_mb=0)
    assert ok2 is False and m2 == {}

    ok3, m3, _ = smb_actions.benchmark_share_throughput(str(tmp_path), size_mb=True)
    assert ok3 is False and m3 == {}


def test_benchmark_share_throughput_cleans_up_on_read_error(tmp_path, monkeypatch):
    real_open = builtins.open

    def flaky_open(file, mode="r", *args, **kwargs):
        if "r" in mode and str(file).startswith(str(tmp_path)):
            raise OSError("Simulated network drop during read")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", flaky_open)
    ok, metrics, msg = smb_actions.benchmark_share_throughput(str(tmp_path), size_mb=1)
    assert ok is False
    assert metrics == {}
    assert "Simulated network drop" in msg
    # Temp file created during write must still be removed in finally
    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------------------
# SharesModule / _SmbProActionsTab UI integration
# ---------------------------------------------------------------------------

def test_shares_module_includes_smb_pro_actions_tab_without_inline_styles(qapp):
    from modules.shared_resources import shares_module

    src_text = Path(shares_module.__file__).read_text(encoding="utf-8")
    assert "setStyleSheet(" not in src_text
    assert "pythoncom" not in src_text

    mod = shares_module.SharesModule()
    mod.create_widget()
    tab_titles = [
        mod._shares_tabs.tabText(i) for i in range(mod._shares_tabs.count())
    ]
    assert "SMB Pro Actions" in tab_titles
    pro = mod._pro_actions_tab
    assert pro._create_share_btn.objectName() == "secPrimaryBtn"
    assert pro._delete_share_btn.objectName() == "compactBtn"
    assert pro._harden_smb_btn.objectName() == "compactBtn"
    assert pro._map_drive_btn.objectName() == "secPrimaryBtn"
    assert pro._disconnect_drive_btn.objectName() == "compactBtn"
    assert pro._disc_on_btn.objectName() == "compactBtn"
    assert pro._disc_off_btn.objectName() == "compactBtn"
    assert pro._mc_on_btn.objectName() == "compactBtn"
    assert pro._mc_off_btn.objectName() == "compactBtn"
    assert pro._bench_btn.objectName() == "secPrimaryBtn"
    assert pro._bench_result_label.objectName() == "mono"
    mod.on_stop()


def test_smb_pro_actions_tab_worker_tracking_and_cancel(qapp, monkeypatch):
    from modules.shared_resources import shares_module

    started = []
    monkeypatch.setattr(
        shares_module.QThreadPool,
        "globalInstance",
        staticmethod(lambda: MagicMock(start=started.append)),
    )

    tab = shares_module._SmbProActionsTab()
    tab._on_check_multichannel()
    assert len(started) == 1
    assert len(tab._workers) == 1
    worker = started[0]
    tab.cancel_all()
    assert worker.is_cancelled is True
    assert tab._workers == []
    # Late result after cancel must be ignored
    worker.signals.result.emit({"ok": True, "server_multichannel": True, "client_multichannel": True, "compression_enabled": True})
    assert "Not checked yet" in tab._mc_status_label.text()


def test_smb_pro_actions_dialogs_return_expected_values(qapp):
    from modules.shared_resources.shares_module import (
        _BenchmarkShareDialog,
        _CreateShareDialog,
        _MapDriveDialog,
    )

    d_create = _CreateShareDialog()
    d_create._name.setText("Media")
    d_create._path.setText(r"D:\Media")
    d_create._read_users.setText("Guests, Alice")
    d_create._full_users.setText("Administrators")
    d_create._remark.setText("Home share")
    assert d_create.values() == ("Media", r"D:\Media", ["Guests", "Alice"], ["Administrators"], "Home share")

    d_map = _MapDriveDialog()
    d_map._unc.setText(r"\\nas\backups")
    d_map._username.setText("nasuser")
    d_map._password.setText("secret")
    d_map._persistent.setChecked(False)
    assert d_map.values() == ("Z:", r"\\nas\backups", "nasuser", "secret", False)

    d_bench = _BenchmarkShareDialog()
    d_bench._target.setText(r"Z:\bench")
    d_bench._size_mb.setValue(32)
    assert d_bench.values() == (r"Z:\bench", 32)
