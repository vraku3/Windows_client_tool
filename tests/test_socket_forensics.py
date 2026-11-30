"""Unit tests for Socket Forensics & Live Port Auditor (engine + UI module)."""
from __future__ import annotations

import ast
import csv
import ctypes
import io
import json
import os
import socket
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from modules.network_diagnostics import socket_forensics as sf
from modules.network_diagnostics.socket_forensics import (
    MIB_TCP_STATE_DELETE_TCB,
    SocketEntry,
    block_process_outbound_firewall,
    diff_socket_snapshots,
    export_sockets_csv,
    export_sockets_json,
    find_port_holders,
    get_ephemeral_port_usage,
    kill_tcp_connection,
    parse_dynamic_port_output,
    snapshot_sockets,
    summarize_socket_states,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_entry(**overrides) -> SocketEntry:
    defaults = dict(
        proto="TCP",
        local_ip="192.168.1.10",
        local_port=52000,
        remote_ip="93.184.216.34",
        remote_port=443,
        state="ESTABLISHED",
        pid=1234,
        process_name="chrome.exe",
        exe_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        exposed_all_interfaces=False,
        is_external=True,
        suspicious_path=False,
        is_new=False,
    )
    defaults.update(overrides)
    return SocketEntry(**defaults)


# ---------------------------------------------------------------------------
# Codebase Rule Compliance Tests
# ---------------------------------------------------------------------------

def test_engine_has_zero_pyqt6_imports():
    engine_path = SRC_DIR / "modules" / "network_diagnostics" / "socket_forensics.py"
    tree = ast.parse(engine_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("PyQt6"), f"Forbidden PyQt6 import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("PyQt6"), f"Forbidden PyQt6 import: {mod}"


def test_ui_module_has_zero_inline_set_stylesheet():
    ui_path = SRC_DIR / "modules" / "network_diagnostics" / "socket_forensics_module.py"
    source = ui_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr != "setStyleSheet", "Inline setStyleSheet() is forbidden"


# ---------------------------------------------------------------------------
# Engine Tests
# ---------------------------------------------------------------------------

def test_snapshot_sockets_flags_and_caching():
    addr = lambda ip, port: SimpleNamespace(ip=ip, port=port)
    fake_conns = [
        # Exposed listener on 0.0.0.0
        SimpleNamespace(
            type=socket.SOCK_STREAM,
            laddr=addr("0.0.0.0", 8080),
            raddr=None,
            status="LISTEN",
            pid=100,
        ),
        # Localhost listener (not exposed)
        SimpleNamespace(
            type=socket.SOCK_STREAM,
            laddr=addr("127.0.0.1", 5432),
            raddr=None,
            status="LISTEN",
            pid=100,
        ),
        # Established external connection from Temp folder (suspicious)
        SimpleNamespace(
            type=socket.SOCK_STREAM,
            laddr=addr("192.168.1.5", 50123),
            raddr=addr("1.1.1.1", 443),
            status="ESTABLISHED",
            pid=200,
        ),
        # Established internal LAN connection (not external)
        SimpleNamespace(
            type=socket.SOCK_STREAM,
            laddr=addr("192.168.1.5", 50124),
            raddr=addr("192.168.1.1", 80),
            status="ESTABLISHED",
            pid=200,
        ),
        # UDP socket
        SimpleNamespace(
            type=socket.SOCK_DGRAM,
            laddr=addr("::", 5353),
            raddr=None,
            status="NONE",
            pid=300,
        ),
    ]

    proc_calls = []

    def fake_process(pid):
        proc_calls.append(pid)
        m = MagicMock()
        if pid == 100:
            m.name.return_value = "node.exe"
            m.exe.return_value = r"C:\Program Files\nodejs\node.exe"
        elif pid == 200:
            m.name.return_value = "dropper.exe"
            m.exe.return_value = r"C:\Users\Alice\AppData\Local\Temp\dropper.exe"
        else:
            m.name.return_value = "svchost.exe"
            m.exe.return_value = r"C:\Windows\System32\svchost.exe"
        return m

    with patch("modules.network_diagnostics.socket_forensics.psutil.net_connections", return_value=fake_conns), \
         patch("modules.network_diagnostics.socket_forensics.psutil.Process", side_effect=fake_process):
        entries = snapshot_sockets()

    assert len(entries) == 5
    # Process cache should only look up each unique PID once
    assert sorted(proc_calls) == [100, 200, 300]

    e0, e1, e2, e3, e4 = entries
    assert e0.exposed_all_interfaces is True
    assert e0.is_external is False
    assert e0.suspicious_path is False

    assert e1.exposed_all_interfaces is False

    assert e2.is_external is True
    assert e2.suspicious_path is True
    assert e2.exposed_all_interfaces is False

    assert e3.is_external is False
    assert e3.suspicious_path is True

    assert e4.proto == "UDP"
    assert e4.state == ""
    assert e4.exposed_all_interfaces is False


def test_summarize_socket_states():
    entries = [
        _make_entry(state="ESTABLISHED"),
        _make_entry(state="ESTABLISHED", suspicious_path=True),
        _make_entry(state="LISTEN", local_ip="0.0.0.0", exposed_all_interfaces=True),
        _make_entry(state="TIME_WAIT"),
        _make_entry(state="CLOSE_WAIT"),
        _make_entry(state="SYN_SENT"),
        _make_entry(proto="UDP", state="", local_port=5353, remote_ip="", remote_port=0, is_external=False),
    ]
    summary = summarize_socket_states(entries)
    assert summary == {
        "ESTABLISHED": 2,
        "LISTEN": 1,
        "TIME_WAIT": 1,
        "CLOSE_WAIT": 1,
        "SYN_SENT": 1,
        "UDP": 1,
        "exposed": 1,
        "suspicious": 1,
    }


def test_find_port_holders():
    entries = [
        _make_entry(local_port=8080, pid=10, process_name="python.exe"),
        _make_entry(local_port=443, pid=20, process_name="nginx.exe"),
        _make_entry(local_port=8080, pid=30, process_name="node.exe"),
    ]
    holders = find_port_holders(8080, entries)
    assert [h.pid for h in holders] == [10, 30]
    assert find_port_holders(9999, entries) == []


def test_kill_tcp_connection_success_and_struct_layout():
    captured = {}

    def fake_set_tcp_entry(row_ptr):
        row = ctypes.cast(row_ptr, ctypes.POINTER(sf._MIB_TCPROW)).contents
        captured["dwState"] = row.dwState
        captured["dwLocalAddr"] = row.dwLocalAddr
        captured["dwLocalPort"] = row.dwLocalPort
        captured["dwRemoteAddr"] = row.dwRemoteAddr
        captured["dwRemotePort"] = row.dwRemotePort
        return 0

    fake_iphlpapi = SimpleNamespace(SetTcpEntry=fake_set_tcp_entry)
    fake_windll = SimpleNamespace(iphlpapi=fake_iphlpapi)

    with patch("modules.network_diagnostics.socket_forensics.ctypes.windll", fake_windll, create=True):
        ok, msg = kill_tcp_connection("192.168.1.10", 51234, "93.184.216.34", 443)

    assert ok is True
    assert "Terminated" in msg
    assert captured["dwState"] == MIB_TCP_STATE_DELETE_TCB
    assert captured["dwLocalAddr"] == struct.unpack("<I", socket.inet_aton("192.168.1.10"))[0]
    assert captured["dwLocalPort"] == socket.htons(51234)
    assert captured["dwRemoteAddr"] == struct.unpack("<I", socket.inet_aton("93.184.216.34"))[0]
    assert captured["dwRemotePort"] == socket.htons(443)


def test_kill_tcp_connection_errors_and_ipv6_rejection():
    ok, msg = kill_tcp_connection("::1", 8080, "::1", 443)
    assert ok is False
    assert "IPv4" in msg

    ok2, msg2 = kill_tcp_connection("127.0.0.1", 70000, "127.0.0.1", 80)
    assert ok2 is False
    assert "65535" in msg2

    fake_windll = SimpleNamespace(iphlpapi=SimpleNamespace(SetTcpEntry=lambda _p: 5))
    with patch("modules.network_diagnostics.socket_forensics.ctypes.windll", fake_windll, create=True):
        ok3, msg3 = kill_tcp_connection("127.0.0.1", 50000, "127.0.0.1", 80)
    assert ok3 is False
    assert "Access denied" in msg3


def test_block_process_outbound_firewall():
    ok_empty, _ = block_process_outbound_firewall("")
    assert ok_empty is False

    completed = SimpleNamespace(returncode=0, stdout="Ok.\n", stderr="")
    with patch("modules.network_diagnostics.socket_forensics.subprocess.run", return_value=completed) as mock_run:
        ok, msg = block_process_outbound_firewall(r"C:\Temp\evil.exe")

    assert ok is True
    assert "evil.exe" in msg
    cmd = mock_run.call_args[0][0]
    assert cmd[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]
    assert "dir=out" in cmd
    assert "action=block" in cmd
    assert r"program=C:\Temp\evil.exe" in cmd


def test_ephemeral_port_usage():
    sample_output = (
        "\nProtocol tcp Dynamic Port Range\n"
        "---------------------------------\n"
        "Start Port      : 49152\n"
        "Number of Ports : 16384\n"
    )
    assert parse_dynamic_port_output(sample_output) == (49152, 16384)

    entries = [
        _make_entry(proto="TCP", local_port=49152),
        _make_entry(proto="TCP", local_port=60000),
        _make_entry(proto="TCP", local_port=443),    # below ephemeral range
        _make_entry(proto="UDP", local_port=55000),  # UDP ignored
    ]
    completed = SimpleNamespace(returncode=0, stdout=sample_output, stderr="")
    with patch("modules.network_diagnostics.socket_forensics.subprocess.run", return_value=completed):
        usage = get_ephemeral_port_usage(entries)

    assert usage["start"] == 49152
    assert usage["count"] == 16384
    assert usage["used"] == 2
    assert usage["pct"] == round((2 / 16384) * 100.0, 2)


def test_diff_socket_snapshots():
    e1 = _make_entry(local_port=50001, pid=100)
    e2 = _make_entry(local_port=50002, pid=200)
    baseline = {e1.snapshot_key()}

    keys = diff_socket_snapshots(baseline, [e1, e2])
    assert e1.is_new is False
    assert e2.is_new is True
    assert keys == {e1.snapshot_key(), e2.snapshot_key()}


def test_export_csv_and_json():
    entries = [
        _make_entry(local_port=51000, process_name="app1.exe", is_new=True),
        _make_entry(proto="UDP", local_port=5353, remote_ip="", remote_port=0, state="", is_external=False),
    ]
    csv_text = export_sockets_csv(entries)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 2
    assert rows[0]["process_name"] == "app1.exe"
    assert rows[0]["is_new"] == "True"
    assert rows[1]["proto"] == "UDP"

    json_text = export_sockets_json(entries)
    parsed = json.loads(json_text)
    assert len(parsed) == 2
    assert parsed[0]["local_port"] == 51000
    assert parsed[1]["proto"] == "UDP"


# ---------------------------------------------------------------------------
# UI Module Tests (offscreen Qt)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def qapp():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_ui_module_safe_before_create_widget(qapp):
    from modules.network_diagnostics.socket_forensics_module import SocketForensicsModule

    mod = SocketForensicsModule()
    fake_app = SimpleNamespace()
    mod.on_start(fake_app)
    assert mod.app is fake_app
    # Must not crash when create_widget() has never been called
    mod.refresh_data()
    mod.on_deactivate()
    mod.on_stop()


def test_ui_module_filters_kpis_and_snapshot_diff(qapp):
    from modules.network_diagnostics.socket_forensics_module import SocketForensicsModule

    mod = SocketForensicsModule()
    mod.on_start(SimpleNamespace())
    widget = mod.create_widget()
    assert widget is not None

    e_est = _make_entry(local_port=51000, state="ESTABLISHED", is_external=True, process_name="chrome.exe")
    e_lis = _make_entry(
        local_port=8080,
        local_ip="0.0.0.0",
        remote_ip="",
        remote_port=0,
        state="LISTEN",
        exposed_all_interfaces=True,
        is_external=False,
        process_name="python.exe",
    )
    e_sus = _make_entry(
        local_port=51001,
        state="TIME_WAIT",
        suspicious_path=True,
        exe_path=r"C:\Users\Test\AppData\Local\Temp\agent.exe",
        process_name="agent.exe",
    )

    mod._on_refresh_done(([e_est, e_lis, e_sus], {"start": 49152, "count": 16384, "used": 2, "pct": 0.01}))

    assert mod._kpi_established.text() == "1"
    assert mod._kpi_listen.text() == "1"
    assert mod._kpi_time_wait.text() == "1"
    assert mod._kpi_exposed.text() == "1"
    assert mod._table.rowCount() == 3

    # Filter by Port Finder
    mod._port_edit.setText("8080")
    assert mod._table.rowCount() == 1
    mod._port_edit.setText("")
    assert mod._table.rowCount() == 3

    # Filter by Suspicious chip
    mod._chip_suspicious.setChecked(True)
    assert mod._table.rowCount() == 1
    mod._chip_suspicious.setChecked(False)
    assert mod._table.rowCount() == 3

    # Take snapshot, then add a new entry on next refresh
    mod._on_take_snapshot()
    e_new = _make_entry(local_port=52222, pid=9999, process_name="newproc.exe")
    mod._on_refresh_done(([e_est, e_lis, e_sus, e_new], {"start": 49152, "count": 16384, "used": 3, "pct": 0.02}))

    mod._chip_new_only.setChecked(True)
    assert mod._table.rowCount() == 1
    mod._chip_new_only.setChecked(False)

    mod.on_deactivate()
    mod.on_stop()
