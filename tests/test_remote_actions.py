"""Unit tests for src/modules/remote_tools/remote_actions.py (fully mocked)."""
from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

from modules.remote_tools import remote_actions as ra
from modules.remote_tools.remote_audit import Row, SEV_HIGH, SEV_OK


def _cp(argv, rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(list(argv), rc, stdout, stderr)


# ---------------------------------------------------------- module hygiene

def test_remote_actions_is_qt_free_and_no_top_level_pythoncom():
    src_path = Path(__file__).resolve().parents[1] / "src" / "modules" / "remote_tools" / "remote_actions.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("PyQt6"), f"Forbidden PyQt6 import: {alias.name}"
                assert alias.name != "pythoncom", "Forbidden pythoncom import"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("PyQt6"), f"Forbidden PyQt6 import: {node.module}"
            assert node.module != "pythoncom", "Forbidden pythoncom import"


# ------------------------------------------------------------------ backup

def test_backup_recording_is_graceful():
    good_backup = MagicMock()
    good_backup.create_restore_point.return_value = "rp-1"
    with patch.object(ra, "_write_reg_dword", return_value=(True, "ok")), \
         patch.object(ra, "_run_cmd", side_effect=lambda argv, **kw: _cp(argv, 0, "OK")):
        res = ra.toggle_rdp(True, backup=good_backup)
    assert res.ok
    good_backup.create_restore_point.assert_called_once_with("Enable Remote Desktop", "remote_tools")

    bad_backup = MagicMock()
    bad_backup.create_restore_point.side_effect = RuntimeError("disk full")
    with patch.object(ra, "_write_reg_dword", return_value=(True, "ok")), \
         patch.object(ra, "_run_cmd", side_effect=lambda argv, **kw: _cp(argv, 0, "OK")):
        res2 = ra.toggle_rdp(False, backup=bad_backup)
    assert res2.ok


# --------------------------------------------------------------- 1. RDP

def test_toggle_rdp_enable_and_disable():
    reg_calls = []
    cmd_calls = []

    def fake_dword(subkey, name, val):
        reg_calls.append((subkey, name, val))
        return True, f"{name}={val}"

    def fake_cmd(argv, **kw):
        cmd_calls.append(list(argv))
        return _cp(argv, 0, "OK")

    with patch.object(ra, "_write_reg_dword", side_effect=fake_dword), \
         patch.object(ra, "_run_cmd", side_effect=fake_cmd):
        res_on = ra.toggle_rdp(True)
        res_off = ra.toggle_rdp(False)

    assert res_on.ok
    assert res_off.ok
    assert reg_calls[0] == (ra._TS_KEY, "fDenyTSConnections", 0)
    assert reg_calls[1] == (ra._TS_KEY, "fDenyTSConnections", 1)
    assert ["sc.exe", "start", "TermService"] in cmd_calls
    assert ["sc.exe", "stop", "TermService"] in cmd_calls
    assert ["netsh", "advfirewall", "firewall", "set", "rule", "group=remote desktop", "new", "enable=Yes"] in cmd_calls
    assert ["netsh", "advfirewall", "firewall", "set", "rule", "group=remote desktop", "new", "enable=No"] in cmd_calls


def test_toggle_rdp_handles_already_running_and_already_stopped():
    def fake_cmd(argv, **kw):
        if argv[:2] == ["sc.exe", "start"]:
            return _cp(argv, 1056, "An instance of the service is already running.")
        if argv[:2] == ["sc.exe", "stop"]:
            return _cp(argv, 1062, "The service has not been started.")
        return _cp(argv, 0, "OK")

    with patch.object(ra, "_write_reg_dword", return_value=(True, "ok")), \
         patch.object(ra, "_run_cmd", side_effect=fake_cmd):
        assert ra.toggle_rdp(True).ok
        assert ra.toggle_rdp(False).ok


def test_toggle_rdp_reports_registry_failure():
    with patch.object(ra, "_write_reg_dword", return_value=(False, "Access denied")), \
         patch.object(ra, "_run_cmd", side_effect=lambda argv, **kw: _cp(argv, 0, "OK")):
        res = ra.toggle_rdp(True)
    assert not res.ok
    assert "Access denied" in res.details


# --------------------------------------------------- 2. Remote Assistance

def test_toggle_remote_assistance_with_and_without_full_control():
    reg_calls = []
    cmd_calls = []

    def fake_dword(subkey, name, val):
        reg_calls.append((subkey, name, val))
        return True, f"{name}={val}"

    def fake_cmd(argv, **kw):
        cmd_calls.append(list(argv))
        return _cp(argv, 0, "OK")

    with patch.object(ra, "_write_reg_dword", side_effect=fake_dword), \
         patch.object(ra, "_run_cmd", side_effect=fake_cmd):
        r1 = ra.toggle_remote_assistance(True, full_control=False)
        r2 = ra.toggle_remote_assistance(False)

    assert r1.ok and r2.ok
    assert (ra._RA_KEY, "fAllowToGetHelp", 1) in reg_calls
    assert (ra._RA_KEY, "fAllowFullControl", 0) in reg_calls
    assert (ra._RA_KEY, "fAllowToGetHelp", 0) in reg_calls
    assert len(reg_calls) == 3  # second call did not touch fAllowFullControl
    assert ["netsh", "advfirewall", "firewall", "set", "rule", "group=remote assistance", "new", "enable=Yes"] in cmd_calls
    assert ["netsh", "advfirewall", "firewall", "set", "rule", "group=remote assistance", "new", "enable=No"] in cmd_calls


# ----------------------------------------------------------- 3. OpenSSH

def test_toggle_openssh_enable_adds_rule_if_missing():
    cmd_calls = []

    def fake_cmd(argv, **kw):
        cmd_calls.append(list(argv))
        if argv[:5] == ["netsh", "advfirewall", "firewall", "set", "rule"]:
            return _cp(argv, 1, "No rules match the specified criteria.")
        return _cp(argv, 0, "OK")

    with patch.object(ra, "_run_cmd", side_effect=fake_cmd):
        res = ra.toggle_openssh(True, startup="manual")

    assert res.ok
    assert ["sc.exe", "config", "sshd", "start=", "demand"] in cmd_calls
    assert ["sc.exe", "start", "sshd"] in cmd_calls
    assert any(c[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"] and "localport=22" in c for c in cmd_calls)


def test_toggle_openssh_invalid_startup():
    res = ra.toggle_openssh(True, startup="bogus")
    assert not res.ok
    assert "Invalid startup type" in res.message


def test_toggle_openssh_not_installed_enable_fails_disable_succeeds():
    def fake_cmd(argv, **kw):
        if argv[0] == "sc.exe":
            return _cp(argv, 1060, "The specified service does not exist as an installed service.")
        return _cp(argv, 1, "No rules match the specified criteria.")

    with patch.object(ra, "_run_cmd", side_effect=fake_cmd):
        res_on = ra.toggle_openssh(True)
        res_off = ra.toggle_openssh(False)

    assert not res_on.ok
    assert "not installed" in res_on.message.lower()
    assert res_off.ok


def test_install_openssh_server():
    with patch.object(ra, "_run_cmd", return_value=_cp(["dism"], 0, "The operation completed successfully.")) as m:
        res = ra.install_openssh_server()
    assert res.ok
    called_argv = m.call_args[0][0]
    assert called_argv == ["dism", "/Online", "/Add-Capability", "/CapabilityName:OpenSSH.Server~~~~0.0.1.0"]

    with patch.object(ra, "_run_cmd", return_value=_cp(["dism"], 740, "Elevated permissions are required.")):
        res_fail = ra.install_openssh_server()
    assert not res_fail.ok


# ------------------------------------------------------------- 4. WinRM

def test_toggle_winrm_enable_and_disable():
    cmd_calls = []

    def fake_cmd(argv, **kw):
        cmd_calls.append(list(argv))
        return _cp(argv, 0, "OK")

    with patch.object(ra, "_run_cmd", side_effect=fake_cmd):
        r_on = ra.toggle_winrm(True)
        r_off = ra.toggle_winrm(False)

    assert r_on.ok and r_off.ok
    assert ["sc.exe", "config", "WinRM", "start=", "auto"] in cmd_calls
    assert ["sc.exe", "start", "WinRM"] in cmd_calls
    assert ["sc.exe", "stop", "WinRM"] in cmd_calls
    assert ["sc.exe", "config", "WinRM", "start=", "disabled"] in cmd_calls
    assert ["netsh", "advfirewall", "firewall", "set", "rule", "group=Windows Remote Management", "new", "enable=Yes"] in cmd_calls
    assert ["netsh", "advfirewall", "firewall", "set", "rule", "group=Windows Remote Management", "new", "enable=No"] in cmd_calls


# --------------------------------------------------------- 5. Harden RDP

def test_harden_rdp_writes_all_four_values():
    writes = []

    def fake_dword(subkey, name, val):
        writes.append((subkey, name, val))
        return True, f"{name}={val}"

    with patch.object(ra, "_write_reg_dword", side_effect=fake_dword):
        res = ra.harden_rdp()

    assert res.ok
    assert writes == [
        (ra._RDP_TCP_KEY, "UserAuthentication", 1),
        (ra._RDP_TCP_KEY, "SecurityLayer", 2),
        (ra._RDP_TCP_KEY, "MinEncryptionLevel", 3),
        (ra._RA_KEY, "CreateEncryptedOnlyTickets", 1),
    ]


# ----------------------------------------------------- 6. Change RDP Port

@pytest.mark.parametrize("bad_port", [0, 80, 1023, 65536, -1, True, "3390"])
def test_change_rdp_port_rejects_invalid(bad_port):
    res = ra.change_rdp_port(bad_port)  # type: ignore[arg-type]
    assert not res.ok
    assert "Invalid RDP port" in res.message


def test_change_rdp_port_valid():
    cmd_calls = []

    def fake_cmd(argv, **kw):
        cmd_calls.append(list(argv))
        return _cp(argv, 0, "OK")

    with patch.object(ra, "_write_reg_dword", return_value=(True, "PortNumber=3390")) as reg_m, \
         patch.object(ra, "_run_cmd", side_effect=fake_cmd):
        res = ra.change_rdp_port(3390)

    assert res.ok
    reg_m.assert_called_once_with(ra._RDP_TCP_KEY, "PortNumber", 3390)
    assert [
        "netsh", "advfirewall", "firewall", "add", "rule",
        "name=WinClientTool RDP Custom Port 3390", "dir=in", "action=allow",
        "protocol=TCP", "localport=3390",
    ] in cmd_calls
    assert [
        "netsh", "advfirewall", "firewall", "add", "rule",
        "name=WinClientTool RDP Custom Port 3390", "dir=in", "action=allow",
        "protocol=UDP", "localport=3390",
    ] in cmd_calls
    assert ["sc.exe", "stop", "TermService"] in cmd_calls
    assert ["sc.exe", "start", "TermService"] in cmd_calls


# --------------------------------------------------- 7. Lockdown All Remote

def test_lockdown_all_remote_aggregates_results():
    backup = MagicMock()
    with patch.object(ra, "toggle_rdp", return_value=ra.ActionResult(True, "RDP off")) as m_rdp, \
         patch.object(ra, "toggle_remote_assistance", return_value=ra.ActionResult(True, "RA off")) as m_ra, \
         patch.object(ra, "toggle_openssh", return_value=ra.ActionResult(True, "SSH off")) as m_ssh, \
         patch.object(ra, "toggle_winrm", return_value=ra.ActionResult(False, "WinRM failed", "denied")) as m_winrm:
        res = ra.lockdown_all_remote(backup=backup)

    assert not res.ok
    assert "WinRM" in res.message
    assert "[OK] RDP" in res.details
    assert "[FAIL] WinRM" in res.details
    # Single top-level restore point, sub-calls get backup=None
    backup.create_restore_point.assert_called_once()
    m_rdp.assert_called_once_with(False, backup=None)
    m_ra.assert_called_once_with(False, full_control=False, backup=None)
    m_ssh.assert_called_once_with(False, backup=None)
    m_winrm.assert_called_once_with(False, backup=None)


# --------------------------------------------- 8. Restrict Firewall LAN Only

@pytest.mark.parametrize("feature,expected_sel", [
    ("rdp", "group=remote desktop"),
    ("assist", "group=remote assistance"),
    ("winrm", "group=Windows Remote Management"),
    ("ssh", "name=OpenSSH-Server-In-TCP"),
])
def test_restrict_firewall_lan_only_features(feature, expected_sel):
    with patch.object(ra, "_run_cmd", return_value=_cp(["netsh"], 0, "Updated 3 rule(s).")) as m:
        res = ra.restrict_firewall_lan_only(feature)
    assert res.ok
    assert m.call_args[0][0] == [
        "netsh", "advfirewall", "firewall", "set", "rule",
        expected_sel, "new", "remoteip=localsubnet",
    ]


def test_restrict_firewall_lan_only_unknown():
    res = ra.restrict_firewall_lan_only("telnet")
    assert not res.ok
    assert "Unknown feature" in res.message


# ------------------------------------------- 9. Remote Desktop Users Group

def test_list_rdp_users_parses_members_and_empty():
    sample_populated = (
        "Alias name     Remote Desktop Users\n"
        "Comment        Members in this group are granted the right to logon remotely\n\n"
        "Members\n\n"
        "-------------------------------------------------------------------------------\n"
        "Alice\n"
        "Bob\n"
        "The command completed successfully.\n"
    )
    with patch.object(ra, "_run_cmd", return_value=_cp(["net"], 0, sample_populated)):
        ok, users, err = ra.list_rdp_users()
    assert ok and err == ""
    assert users == ["Alice", "Bob"]

    sample_empty = (
        "Alias name     Remote Desktop Users\n"
        "Members\n"
        "-------------------------------------------------------------------------------\n"
        "The command completed successfully.\n"
    )
    with patch.object(ra, "_run_cmd", return_value=_cp(["net"], 0, sample_empty)):
        ok2, users2, err2 = ra.list_rdp_users()
    assert ok2 and users2 == [] and err2 == ""


def test_add_and_remove_rdp_user():
    with patch.object(ra, "_run_cmd", return_value=_cp(["net"], 0, "The command completed successfully.")) as m:
        r_add = ra.add_rdp_user("Alice")
        r_del = ra.remove_rdp_user("Alice")

    assert r_add.ok and r_del.ok
    assert m.call_args_list[0][0][0] == ["net", "localgroup", "Remote Desktop Users", "Alice", "/add"]
    assert m.call_args_list[1][0][0] == ["net", "localgroup", "Remote Desktop Users", "Alice", "/delete"]

    assert not ra.add_rdp_user("").ok
    assert not ra.remove_rdp_user("/add").ok


# -------------------------------------------- 10. WinRM TrustedHosts

def test_get_and_set_winrm_trusted_hosts():
    with patch.object(ra, "_read_reg_str", return_value=(True, "*", "")):
        assert ra.get_winrm_trusted_hosts() == (True, "*", True)

    with patch.object(ra, "_read_reg_str", return_value=(True, "192.168.1.10, server2", "")):
        assert ra.get_winrm_trusted_hosts() == (True, "192.168.1.10, server2", False)

    with patch.object(ra, "_read_reg_str", return_value=(False, "", "Access denied")):
        assert ra.get_winrm_trusted_hosts() == (False, "", False)

    with patch.object(ra, "_write_reg_str", return_value=(True, "ok")) as w:
        res = ra.set_winrm_trusted_hosts(" 192.168.1.10 ,  host2 ")
    assert res.ok
    w.assert_called_once_with(ra._WSMAN_CLIENT_KEY, "TrustedHosts", "192.168.1.10,host2")


# ---------------------------------------------- 11. Account Lockout Policy

def test_check_lockout_policy_variants():
    never_out = (
        "Force user logoff how long after time expires?:       Never\n"
        "Lockout threshold:                                    Never\n"
        "The command completed successfully.\n"
    )
    with patch.object(ra, "_run_cmd", return_value=_cp(["net", "accounts"], 0, never_out)):
        info = ra.check_lockout_policy()
    assert info["threshold"] is None
    assert "Never" in info["warning"]
    assert "Lockout threshold" in info["raw"]

    good_out = "Lockout threshold:                                    5\n"
    with patch.object(ra, "_run_cmd", return_value=_cp(["net", "accounts"], 0, good_out)):
        info_ok = ra.check_lockout_policy()
    assert info_ok["threshold"] == 5
    assert info_ok["warning"] == ""

    high_out = "Lockout threshold:                                    25\n"
    with patch.object(ra, "_run_cmd", return_value=_cp(["net", "accounts"], 0, high_out)):
        info_high = ra.check_lockout_policy()
    assert info_high["threshold"] == 25
    assert "high" in info_high["warning"].lower()

    with patch.object(ra, "_run_cmd", return_value=_cp(["net", "accounts"], 5, "", "Access denied")):
        info_err = ra.check_lockout_policy()
    assert info_err["threshold"] is None
    assert "Could not query" in info_err["warning"]


# -------------------------------------------- 12. Listener Interface Bindings

def test_check_listener_bindings_and_classification():
    fake_conns = [
        SimpleNamespace(status=psutil.CONN_LISTEN, laddr=SimpleNamespace(ip="0.0.0.0", port=3389)),
        SimpleNamespace(status=psutil.CONN_LISTEN, laddr=SimpleNamespace(ip="::", port=3389)),
        SimpleNamespace(status=psutil.CONN_LISTEN, laddr=SimpleNamespace(ip="127.0.0.1", port=22)),
        SimpleNamespace(status=psutil.CONN_ESTABLISHED, laddr=SimpleNamespace(ip="0.0.0.0", port=5985)),
        SimpleNamespace(status=psutil.CONN_LISTEN, laddr=SimpleNamespace(ip="0.0.0.0", port=8080)),
    ]
    with patch.object(psutil, "net_connections", return_value=fake_conns):
        bindings = ra.check_listener_bindings((3389, 22, 5985, 5986))

    assert bindings == {3389: ["0.0.0.0", "::"], 22: ["127.0.0.1"], 5985: [], 5986: []}
    assert ra.is_exposed_all_interfaces(bindings[3389]) is True
    assert ra.is_exposed_all_interfaces(bindings[22]) is False
    assert ra.is_exposed_all_interfaces(bindings[5985]) is False


def test_check_listener_bindings_handles_access_denied():
    with patch.object(psutil, "net_connections", side_effect=psutil.AccessDenied(0)):
        bindings = ra.check_listener_bindings((3389, 22))
    assert bindings == {3389: [], 22: []}


# -------------------------------------------- 13. Exposure Report Export

def test_export_exposure_report_json_and_markdown():
    rows = [
        Row("Remote Desktop", "On", "port 3389; NLA off", SEV_HIGH, ["NLA is disabled"]),
        Row("WinRM", "Off", "stopped", SEV_OK),
    ]
    bindings = {3389: ["0.0.0.0", "::"], 22: ["127.0.0.1"], 5985: []}
    third_party = [{"name": "AnyDesk", "status": "running"}]
    vpn_ifaces = [{"name": "Tailscale", "address": "100.64.0.1"}]

    raw_json = ra.export_exposure_report(
        rows, third_party=third_party, vpn_ifaces=vpn_ifaces, bindings=bindings, fmt="json"
    )
    parsed = json.loads(raw_json)
    assert len(parsed["rows"]) == 2
    assert parsed["rows"][0]["feature"] == "Remote Desktop"
    assert parsed["bindings"]["3389"]["exposed_all_interfaces"] is True
    assert parsed["bindings"]["22"]["exposed_all_interfaces"] is False
    assert parsed["bindings"]["5985"]["listening"] is False
    assert parsed["third_party"][0]["name"] == "AnyDesk"
    assert parsed["vpn_ifaces"][0]["name"] == "Tailscale"

    md = ra.export_exposure_report(
        rows, third_party=third_party, vpn_ifaces=vpn_ifaces, bindings=bindings, fmt="markdown"
    )
    assert "# Remote Access Exposure Report" in md
    assert "| Remote Desktop | On | high |" in md
    assert "NLA is disabled" in md
    assert "| 3389 | 0.0.0.0, :: | All interfaces |" in md
    assert "| 22 | 127.0.0.1 | Restricted / loopback |" in md
    assert "AnyDesk" in md
    assert "Tailscale" in md

    with pytest.raises(ValueError):
        ra.export_exposure_report(rows, fmt="xml")
