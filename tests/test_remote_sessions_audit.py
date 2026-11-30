"""Unit tests for Remote Sessions, 3rd-Party Remote Apps, VPN/Mesh, Auth History,
and headless SessionsAuditTab UI.
"""
from __future__ import annotations

import os
import socket
import types
from pathlib import Path
from unittest.mock import patch

import pytest

from modules.remote_tools import sessions_audit as sa


# ---------------------------------------------------------------------------
# 1. qwinsta & active sessions
# ---------------------------------------------------------------------------


SAMPLE_QWINSTA = """\
 SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE
 services                                    0  Disc
>console           alice                     1  Active
 rdp-tcp                                 65536  Listen
 rdp-tcp#5         bob                       2  Active  rdpwd
                   charlie                   3  Disc
"""


def test_parse_qwinsta_extracts_active_and_disconnected_rdp_sessions():
    sessions = sa.parse_qwinsta(SAMPLE_QWINSTA)
    assert len(sessions) == 2

    bob = sessions[0]
    assert bob.session_type == "RDP"
    assert bob.session_id == "2"
    assert bob.username == "bob"
    assert bob.state == "Active"
    assert "rdp-tcp#5" in bob.detail

    charlie = sessions[1]
    assert charlie.session_type == "RDP"
    assert charlie.session_id == "3"
    assert charlie.username == "charlie"
    assert charlie.state == "Disconnected"


def test_parse_qwinsta_handles_empty_and_header_only():
    assert sa.parse_qwinsta("") == []
    assert sa.parse_qwinsta(" SESSIONNAME USERNAME ID STATE TYPE DEVICE\n") == []


def test_list_active_sessions_combines_qwinsta_and_tcp_connections():
    def fake_run(args, timeout=15):
        return 0, SAMPLE_QWINSTA, ""

    Addr = types.SimpleNamespace
    Conn = types.SimpleNamespace
    fake_conns = [
        # Established RDP connection enriches bob's active RDP session
        Conn(status="ESTABLISHED", laddr=Addr(ip="192.168.1.10", port=3389), raddr=Addr(ip="192.168.1.50", port=52001), pid=1234),
        # Established SSH connection
        Conn(status="ESTABLISHED", laddr=Addr(ip="192.168.1.10", port=22), raddr=Addr(ip="10.0.0.5", port=44112), pid=None),
        # Established SMB connection
        Conn(status="ESTABLISHED", laddr=Addr(ip="192.168.1.10", port=445), raddr=Addr(ip="192.168.1.88", port=55123), pid=None),
        # Loopback should be ignored
        Conn(status="ESTABLISHED", laddr=Addr(ip="127.0.0.1", port=22), raddr=Addr(ip="127.0.0.1", port=60000), pid=None),
        # Non-remote port should be ignored
        Conn(status="ESTABLISHED", laddr=Addr(ip="192.168.1.10", port=443), raddr=Addr(ip="8.8.8.8", port=443), pid=None),
    ]

    with patch.object(sa, "_run_cmd", side_effect=fake_run), \
         patch.object(sa, "_read_custom_rdp_port", return_value=3389), \
         patch("psutil.net_connections", return_value=fake_conns):
        sessions, errors = sa.list_active_sessions()

    assert errors == []
    by_type = {}
    for s in sessions:
        by_type.setdefault(s.session_type, []).append(s)

    assert len(by_type["RDP"]) == 2
    assert by_type["RDP"][0].remote_ip == "192.168.1.50"
    assert len(by_type["SSH"]) == 1
    assert by_type["SSH"][0].remote_ip == "10.0.0.5"
    assert len(by_type["SMB"]) == 1
    assert by_type["SMB"][0].remote_ip == "192.168.1.88"


def test_session_actions_validate_ids_and_call_native_tools():
    ok, msg = sa.disconnect_session("tcp:22->44112")
    assert not ok and "Invalid" in msg

    ok, msg = sa.logoff_session("")
    assert not ok and "Invalid" in msg

    ok, msg = sa.send_session_message("2", "   ")
    assert not ok and "empty" in msg.lower()

    calls = []
    with patch.object(sa, "_run_cmd", side_effect=lambda args, timeout=15: (calls.append(list(args)) or (0, "", ""))):
        assert sa.disconnect_session("2")[0] is True
        assert sa.logoff_session("3")[0] is True
        assert sa.send_session_message("2", "Maintenance soon")[0] is True

    assert calls == [
        ["tsdiscon", "2"],
        ["logoff", "3"],
        ["msg", "2", "Maintenance soon"],
    ]


# ---------------------------------------------------------------------------
# 2. 3rd-party remote apps & game streaming
# ---------------------------------------------------------------------------


def test_match_third_party_apps_detects_processes_services_and_ports():
    proc_map = {
        "anydesk.exe": [4010, 4011],
        "sunshine.exe": [5100],
    }
    service_map = {
        "anydesk": "running",
        "rustdesk": "stopped",
        "chromoting": "running",
    }
    pid_ports = {
        4010: [7070],
        5100: [47984, 47989],
    }
    all_listen = {7070, 47984, 47989, 5938}  # 5938 -> TeamViewer unique port

    apps = sa._match_third_party_apps(proc_map, service_map, pid_ports, all_listen)
    by_name = {a.name: a for a in apps}

    assert "AnyDesk" in by_name
    assert by_name["AnyDesk"].running is True
    assert by_name["AnyDesk"].pids == [4010, 4011]
    assert by_name["AnyDesk"].ports == [7070]
    assert by_name["AnyDesk"].service_name == "AnyDesk"

    assert "Sunshine" in by_name
    assert by_name["Sunshine"].category == "Game Streaming"
    assert by_name["Sunshine"].ports == [47984, 47989]

    assert "RustDesk" in by_name
    assert by_name["RustDesk"].running is False
    assert by_name["RustDesk"].service_status == "stopped"

    assert "Chrome Remote Desktop" in by_name
    assert by_name["Chrome Remote Desktop"].running is True

    assert "TeamViewer" in by_name
    assert by_name["TeamViewer"].ports == [5938]


def test_stop_remote_app_stops_disables_and_terminates():
    app = sa.ThirdPartyRemoteApp(
        name="AnyDesk",
        category="Remote Control",
        running=True,
        service_name="AnyDesk",
        service_status="running",
        pids=[9999],
        ports=[7070],
    )
    cmds = []
    terminated = []

    class FakeProc:
        def __init__(self, pid):
            self.pid = pid

        def terminate(self):
            terminated.append(self.pid)

    with patch.object(sa, "_run_cmd", side_effect=lambda args, timeout=15: (cmds.append(list(args)) or (0, "", ""))), \
         patch("psutil.Process", side_effect=FakeProc):
        ok, msg = sa.stop_remote_app(app, disable_service=True)

    assert ok is True
    assert ["sc.exe", "stop", "AnyDesk"] in cmds
    assert ["sc.exe", "config", "AnyDesk", "start=", "disabled"] in cmds
    assert terminated == [9999]
    assert "Disabled service" in msg


# ---------------------------------------------------------------------------
# 3. VPN & Mesh detector
# ---------------------------------------------------------------------------


def test_match_vpn_mesh_extracts_interfaces_and_service_fallback():
    Addr = types.SimpleNamespace
    Stat = types.SimpleNamespace

    if_addrs = {
        "Tailscale": [
            Addr(family=socket.AF_INET, address="100.64.12.34"),
            Addr(family=socket.AF_INET6, address="fe80::1%12"),
            Addr(family=socket.AF_INET6, address="fd7a:115c:a1e0::1234"),
        ],
        "wg-home": [
            Addr(family=socket.AF_INET, address="10.200.0.2"),
        ],
        "Ethernet": [
            Addr(family=socket.AF_INET, address="192.168.1.10"),
        ],
    }
    if_stats = {
        "Tailscale": Stat(isup=True),
        "wg-home": Stat(isup=False),
        "Ethernet": Stat(isup=True),
    }
    service_map = {
        "zerotieroneservice": "running",
    }

    vpns = sa._match_vpn_mesh(if_addrs, if_stats, service_map)
    by_prod = {v.product: v for v in vpns}

    assert set(by_prod.keys()) == {"Tailscale", "WireGuard", "ZeroTier"}
    assert by_prod["Tailscale"].status == "Up"
    assert by_prod["Tailscale"].ips == ["100.64.12.34", "fd7a:115c:a1e0::1234"]
    assert by_prod["WireGuard"].status == "Down"
    assert by_prod["WireGuard"].ips == ["10.200.0.2"]
    assert by_prod["ZeroTier"].status == "Running"


# ---------------------------------------------------------------------------
# 4. XML Auth Log Parsing & read_remote_auth_history
# ---------------------------------------------------------------------------


SAMPLE_RDP_XML = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1149</EventID>
    <TimeCreated SystemTime="2026-11-30T18:10:05.1234567Z"/>
  </System>
  <UserData>
    <EventXML xmlns="Event_NS">
      <Param1>bob</Param1>
      <Param2>WORKGROUP</Param2>
      <Param3>192.168.1.50</Param3>
    </EventXML>
  </UserData>
</Event>
"""

SAMPLE_SECURITY_XML = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4624</EventID>
    <TimeCreated SystemTime="2026-11-30T18:11:00.000Z"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">bob</Data>
    <Data Name="TargetDomainName">MYPC</Data>
    <Data Name="LogonType">10</Data>
    <Data Name="IpAddress">192.168.1.50</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4624</EventID>
    <TimeCreated SystemTime="2026-11-30T18:11:05.000Z"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">alice</Data>
    <Data Name="TargetDomainName">MYPC</Data>
    <Data Name="LogonType">2</Data>
    <Data Name="IpAddress">-</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2026-11-30T18:12:00.000Z"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">admin</Data>
    <Data Name="TargetDomainName">MYPC</Data>
    <Data Name="LogonType">10</Data>
    <Data Name="IpAddress">203.0.113.42</Data>
    <Data Name="SubStatus">0xc000006a</Data>
  </EventData>
</Event>
"""

SAMPLE_SSH_XML = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4</EventID>
    <TimeCreated SystemTime="2026-11-30T18:15:00.000Z"/>
  </System>
  <EventData>
    <Data Name="payload">Accepted publickey for dev from 10.0.0.9 port 51234 ssh2</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4</EventID>
    <TimeCreated SystemTime="2026-11-30T18:16:00.000Z"/>
  </System>
  <EventData>
    <Data Name="payload">Failed password for invalid user root from 198.51.100.7 port 44321 ssh2</Data>
  </EventData>
</Event>
"""


def test_parse_auth_event_xml_rdp_security_and_openssh():
    rdp = sa.parse_auth_event_xml(SAMPLE_RDP_XML, "RDP")
    assert len(rdp) == 1
    assert rdp[0].event_id == 1149
    assert rdp[0].user == "WORKGROUP\\bob"
    assert rdp[0].remote_ip == "192.168.1.50"
    assert rdp[0].outcome == "Success"
    assert rdp[0].timestamp == "2026-11-30 18:10:05"

    sec = sa.parse_auth_event_xml(SAMPLE_SECURITY_XML, "Security")
    # LogonType 2 interactive 4624 should be filtered out; LogonType 10 + 4625 kept
    assert len(sec) == 2
    assert sec[0].event_id == 4624 and sec[0].outcome == "Success" and sec[0].remote_ip == "192.168.1.50"
    assert sec[1].event_id == 4625 and sec[1].outcome == "Failed" and sec[1].remote_ip == "203.0.113.42"
    assert "0xc000006a" in sec[1].message

    ssh = sa.parse_auth_event_xml(SAMPLE_SSH_XML, "OpenSSH")
    assert len(ssh) == 2
    assert ssh[0].outcome == "Success" and ssh[0].user == "dev" and ssh[0].remote_ip == "10.0.0.9"
    assert ssh[1].outcome == "Failed" and ssh[1].user == "root" and ssh[1].remote_ip == "198.51.100.7"


def test_read_remote_auth_history_records_access_denied_gracefully():
    def fake_run(args, timeout=20):
        channel = args[2]
        if channel == "Security":
            return 5, "", "Failed to open event query. Access is denied."
        if channel == "OpenSSH/Operational":
            return 15007, "", "The specified channel could not be found."
        return 0, SAMPLE_RDP_XML, ""

    with patch.object(sa, "_run_cmd", side_effect=fake_run):
        entries, errors = sa.read_remote_auth_history(days=7, max_events=50)

    assert len(entries) == 1
    assert entries[0].source == "RDP"
    assert len(errors) == 1
    assert "Access denied" in errors[0]


# ---------------------------------------------------------------------------
# 5. Headless UI test (SessionsAuditTab) + QSS cleanliness check
# ---------------------------------------------------------------------------


def test_sessions_tab_has_zero_inline_stylesheets():
    tab_path = Path(__file__).resolve().parents[1] / "src" / "modules" / "remote_tools" / "sessions_tab.py"
    source = tab_path.read_text(encoding="utf-8")
    assert "setStyleSheet(" not in source


def test_sessions_audit_tab_headless_instantiation_and_population():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    from modules.remote_tools.sessions_tab import SessionsAuditTab

    tab = SessionsAuditTab()
    assert tab.loaded is False

    # Feed synthetic audit payload directly into callback
    tab._on_audit_result({
        "sessions": [
            sa.ActiveSession("RDP", "2", "bob", "Active", "192.168.1.50", "rdp-tcp#5"),
            sa.ActiveSession("SSH", "tcp:22->50000", "dev", "Established", "10.0.0.9", "sshd.exe"),
        ],
        "sess_errors": [],
        "apps": [
            sa.ThirdPartyRemoteApp("Sunshine", "Game Streaming", True, "SunshineService", "running", [1234], [47984]),
        ],
        "vpns": [
            sa.VpnMeshInterface("Tailscale", "Tailscale", ["100.64.1.2"], "Up"),
        ],
        "auth_entries": [
            sa.AuthLogEntry("2026-11-30 18:10:05", "RDP", 1149, "Success", "bob", "192.168.1.50", "RDP ok"),
            sa.AuthLogEntry("2026-11-30 18:12:00", "Security", 4625, "Failed", "admin", "203.0.113.42", "Bad password"),
        ],
        "auth_errors": [],
    })

    assert tab._kpi_sessions.text() == "2"
    assert "1 running" in tab._kpi_apps.text()
    assert "100.64.1.2" in tab._kpi_vpn.text()
    assert tab._sessions_table.rowCount() == 2
    assert tab._apps_table.rowCount() == 1
    assert tab._history_table.rowCount() == 2

    # Test outcome filter
    tab._outcome_filter.setCurrentText("Failed")
    assert tab._history_table.rowCount() == 1
    assert tab._history_table.item(0, 3).text() == "Failed"

    # Selecting RDP row enables RDP action buttons; selecting SSH row disables them
    tab._sessions_table.selectRow(0)
    assert tab._btn_disconnect.isEnabled() is True
    assert tab._btn_logoff.isEnabled() is True
    assert tab._btn_msg.isEnabled() is True

    tab._sessions_table.selectRow(1)
    assert tab._btn_disconnect.isEnabled() is False

    # cancel_all() must be safe when idle
    tab.cancel_all()
    tab.deleteLater()
    app.processEvents()
