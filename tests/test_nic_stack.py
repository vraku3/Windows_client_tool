"""Unit tests for NIC & Stack Pro engine (`nic_stack.py`) and UI (`nic_stack_module.py`)."""
from __future__ import annotations

import ast
import os
import socket
import subprocess
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modules.network_diagnostics import nic_stack

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_PATH = REPO_ROOT / "src" / "modules" / "network_diagnostics" / "nic_stack.py"
MODULE_PATH = REPO_ROOT / "src" / "modules" / "network_diagnostics" / "nic_stack_module.py"

_Snics = namedtuple("snicstats", ["isup", "duplex", "speed", "mtu", "flags"])
_Snetio = namedtuple(
    "snetio",
    ["bytes_sent", "bytes_recv", "packets_sent", "packets_recv", "errin", "errout", "dropin", "dropout"],
)
_Snaddr = namedtuple("snicaddr", ["family", "address", "netmask", "broadcast", "ptp"])


def _cp(stdout: str = "", stderr: str = "", rc: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=["mock"], returncode=rc, stdout=stdout, stderr=stderr)


# ---------------------------------------------------------------------------
# Architectural & Policy Guards
# ---------------------------------------------------------------------------
def test_engine_has_zero_pyqt6_or_pythoncom_or_add_type():
    src = ENGINE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("PyQt6"), f"PyQt6 imported in engine: {alias.name}"
                assert alias.name != "pythoncom", "pythoncom imported in engine"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("PyQt6"), f"PyQt6 imported in engine: {mod}"
            assert mod != "pythoncom", "pythoncom imported in engine"
    assert "Add-Type" not in src


def test_ui_module_has_zero_inline_set_style_sheet():
    src = MODULE_PATH.read_text(encoding="utf-8")
    assert "setStyleSheet(" not in src, "Inline setStyleSheet() is forbidden in nic_stack_module.py"
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr != "setStyleSheet", "Inline setStyleSheet() call found in AST"


# ---------------------------------------------------------------------------
# 1. NIC Stats & Cable Degradation
# ---------------------------------------------------------------------------
def test_list_nic_stats_detects_100mbps_cable_warning():
    stats = {
        "Ethernet": _Snics(True, 2, 100, 1500, ""),
        "Wi-Fi": _Snics(True, 2, 866, 1500, ""),
        "OldLan": _Snics(False, 2, 100, 1500, ""),
    }
    io = {
        "Ethernet": _Snetio(1000, 2000, 10, 20, 3, 1, 2, 0),
        "Wi-Fi": _Snetio(500, 600, 5, 6, 0, 0, 0, 0),
        "OldLan": _Snetio(0, 0, 0, 0, 0, 0, 0, 0),
    }
    with patch.object(nic_stack.psutil, "net_if_stats", return_value=stats), \
         patch.object(nic_stack.psutil, "net_io_counters", return_value=io):
        rows = nic_stack.list_nic_stats()

    by_name = {r["name"]: r for r in rows}
    assert by_name["Ethernet"]["cable_degraded_warning"] is True
    assert by_name["Ethernet"]["errin"] == 3
    assert by_name["Ethernet"]["dropin"] == 2
    assert by_name["Wi-Fi"]["cable_degraded_warning"] is False
    # Down adapter at 100 Mbps should NOT trigger cable degraded warning
    assert by_name["OldLan"]["cable_degraded_warning"] is False
    # Active adapters sort before down adapters
    assert rows[-1]["name"] == "OldLan"


# ---------------------------------------------------------------------------
# 2. TCP Global Parameters
# ---------------------------------------------------------------------------
def test_get_and_set_tcp_global_params():
    sample_out = (
        "Querying active state...\n\n"
        "TCP Global Parameters\n"
        "----------------------------------------------\n"
        "Receive-Side Scaling State          : enabled\n"
        "Receive Window Auto-Tuning Level    : normal\n"
        "ECN Capability                      : disabled\n"
        "RFC 1323 Timestamps                 : allowed\n"
    )
    with patch.object(nic_stack, "_run_cmd", return_value=_cp(stdout=sample_out)):
        ok, params, err = nic_stack.get_tcp_global_params()
    assert ok is True
    assert err == ""
    assert params["Receive Window Auto-Tuning Level"] == "normal"
    assert params["ECN Capability"] == "disabled"

    # Reject unsupported key / value without shelling out
    ok_bad_k, msg_bad_k = nic_stack.set_tcp_global_param("badkey", "normal")
    assert ok_bad_k is False
    assert "Unsupported" in msg_bad_k

    ok_bad_v, msg_bad_v = nic_stack.set_tcp_global_param("autotuninglevel", "bogus")
    assert ok_bad_v is False
    assert "Invalid value" in msg_bad_v

    with patch.object(nic_stack, "_run_cmd", return_value=_cp(stdout="Ok.\n")) as mock_run:
        ok_set, msg_set = nic_stack.set_tcp_global_param("autotuninglevel", "normal")
    assert ok_set is True
    assert "autotuninglevel = normal" in msg_set
    mock_run.assert_called_once_with(
        ["netsh", "int", "tcp", "set", "global", "autotuninglevel=normal"],
        timeout=20.0,
    )


# ---------------------------------------------------------------------------
# 3. NIC Advanced Properties & Presets
# ---------------------------------------------------------------------------
def test_nic_advanced_properties_and_presets():
    single_json = '{"DisplayName":"Interrupt Moderation","DisplayValue":"Enabled","RegistryKeyword":"*InterruptModeration"}'
    with patch.object(nic_stack, "_run_ps", return_value=_cp(stdout=single_json)):
        ok, props, err = nic_stack.get_nic_advanced_properties("Ethernet")
    assert ok is True
    assert err == ""
    assert len(props) == 1
    assert props[0]["RegistryKeyword"] == "*InterruptModeration"

    for preset_name in ("Low-Latency Gaming", "Max Throughput", "Windows Default"):
        assert preset_name in nic_stack.NIC_PRESETS
        lines = nic_stack.preview_nic_preset(preset_name)
        assert len(lines) >= 2
        assert preset_name in lines[0]

    assert nic_stack.preview_nic_preset("NonExistent") == []


# ---------------------------------------------------------------------------
# 4. Profile, Metric, ARP, DHCP
# ---------------------------------------------------------------------------
def test_profile_metric_arp_dhcp():
    ok_bad, _ = nic_stack.set_network_profile("Ethernet", "Domain")
    assert ok_bad is False

    with patch.object(nic_stack, "_run_ps", return_value=_cp()):
        ok, msg = nic_stack.set_network_profile("Ethernet", "Private")
    assert ok is True
    assert "Private" in msg

    ok_m_bad, _ = nic_stack.set_interface_metric("Ethernet", 0)
    assert ok_m_bad is False

    with patch.object(nic_stack, "_run_cmd", return_value=_cp()):
        ok_m, msg_m = nic_stack.set_interface_metric("Ethernet", 15)
    assert ok_m is True
    assert "15" in msg_m

    with patch.object(nic_stack, "_run_cmd", return_value=_cp()):
        assert nic_stack.flush_arp_cache()[0] is True
        assert nic_stack.dhcp_renew()[0] is True

    with patch.object(nic_stack, "_run_cmd", return_value=_cp(stdout="The requested operation requires elevation.", rc=1)):
        ok_ref, msg_ref = nic_stack.flush_arp_cache()
    assert ok_ref is False
    assert "Administrator" in msg_ref


# ---------------------------------------------------------------------------
# 5. Native pktmon Capture & Drop Counters
# ---------------------------------------------------------------------------
def test_pktmon_start_stop_and_drops():
    # Invalid filters rejected before subprocess call
    assert nic_stack.pktmon_start_capture(port_filter=70000)[0] is False
    assert nic_stack.pktmon_start_capture(ip_filter="not-an-ip")[0] is False

    with patch.object(nic_stack, "_run_cmd", return_value=_cp(stdout="Started")) as mock_run:
        ok, msg = nic_stack.pktmon_start_capture(port_filter=443, ip_filter="1.1.1.1", etl_path=r"C:\Temp\cap.etl")
    assert ok is True
    assert "cap.etl" in msg
    assert mock_run.call_count == 3
    assert mock_run.call_args_list[0].args[0] == ["pktmon", "filter", "remove"]
    assert mock_run.call_args_list[1].args[0] == ["pktmon", "filter", "add", "WinClientToolFilter", "-i", "1.1.1.1", "-p", "443"]
    assert mock_run.call_args_list[2].args[0] == ["pktmon", "start", "--capture", "--pkt-size", "128", "--file-name", r"C:\Temp\cap.etl"]

    with patch.object(nic_stack, "_run_cmd", return_value=_cp(stdout="Converted")) as mock_stop:
        ok_s, msg_s = nic_stack.pktmon_stop_and_convert(r"C:\Temp\cap.etl", r"C:\Temp\cap.pcapng")
    assert ok_s is True
    assert "cap.pcapng" in msg_s
    assert mock_stop.call_args_list[0].args[0] == ["pktmon", "stop"]
    assert mock_stop.call_args_list[1].args[0] == ["pktmon", "etl2pcap", r"C:\Temp\cap.etl", "--out", r"C:\Temp\cap.pcapng"]

    with patch.object(nic_stack, "_run_cmd", return_value=_cp(stdout="Drop Count: 42 (Firewall)")):
        ok_d, out_d = nic_stack.pktmon_drop_counters()
    assert ok_d is True
    assert "42" in out_d


# ---------------------------------------------------------------------------
# 6. Unified Proxy Inspector
# ---------------------------------------------------------------------------
def test_unified_proxy_inspector_and_clear(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:8080")
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)

    reg_values = {
        "ProxyEnable": (1, 4),
        "ProxyServer": ("127.0.0.1:8888", 1),
        "AutoConfigURL": ("http://localhost/proxy.pac", 1),
    }

    fake_key = MagicMock()
    fake_key.__enter__.return_value = fake_key

    def fake_query(_key, name):
        if name in reg_values:
            return reg_values[name]
        raise FileNotFoundError(name)

    winhttp_out = (
        "Current WinHTTP proxy settings:\n\n"
        "    Proxy Server(s) :  proxy.local:3128\n"
        "    Bypass List     :  localhost\n"
    )

    with patch.object(nic_stack.winreg, "OpenKey", return_value=fake_key), \
         patch.object(nic_stack.winreg, "QueryValueEx", side_effect=fake_query), \
         patch.object(nic_stack, "_run_cmd", return_value=_cp(stdout=winhttp_out)):
        state = nic_stack.get_unified_proxy_state()

    assert state["any_active"] is True
    assert state["wininet"]["proxy_enable"] is True
    assert state["wininet"]["proxy_server"] == "127.0.0.1:8888"
    assert state["wininet"]["auto_config_url"] == "http://localhost/proxy.pac"
    assert state["winhttp"]["direct"] is False
    assert state["winhttp"]["proxy_server"] == "proxy.local:3128"
    assert state["env"]["HTTP_PROXY"] == "http://127.0.0.1:8080"

    with patch.object(nic_stack.winreg, "OpenKey", return_value=fake_key), \
         patch.object(nic_stack.winreg, "SetValueEx") as mock_set, \
         patch.object(nic_stack.winreg, "DeleteValue"), \
         patch.object(nic_stack, "_run_cmd", return_value=_cp(stdout="Direct access")):
        ok_c, msg_c = nic_stack.clear_all_proxies()

    assert ok_c is True
    assert "WinINET" in msg_c
    assert "HTTP_PROXY" not in os.environ
    mock_set.assert_called_once()


# ---------------------------------------------------------------------------
# 7. WSL2 / Hyper-V Virtual Subnet Conflict Detector
# ---------------------------------------------------------------------------
def test_virtual_subnet_conflict_detection():
    overlapping = {
        "Ethernet": [_Snaddr(socket.AF_INET, "192.168.1.15", "255.255.255.0", None, None)],
        "vEthernet (WSL)": [_Snaddr(socket.AF_INET, "192.168.1.200", "255.255.255.0", None, None)],
        "Loopback Pseudo-Interface 1": [_Snaddr(socket.AF_INET, "127.0.0.1", "255.0.0.0", None, None)],
    }
    conflicts = nic_stack.find_subnet_conflicts_from_addrs(overlapping)
    assert len(conflicts) == 1
    assert conflicts[0]["virtual_adapter"] == "vEthernet (WSL)"
    assert conflicts[0]["physical_adapter"] == "Ethernet"
    assert conflicts[0]["virtual_network"] == "192.168.1.0/24"

    disjoint = {
        "Ethernet": [_Snaddr(socket.AF_INET, "192.168.1.15", "255.255.255.0", None, None)],
        "vEthernet (WSL)": [_Snaddr(socket.AF_INET, "172.24.0.1", "255.255.240.0", None, None)],
    }
    assert nic_stack.find_subnet_conflicts_from_addrs(disjoint) == []


# ---------------------------------------------------------------------------
# 8. TLS Certificate Inspector
# ---------------------------------------------------------------------------
def test_inspect_tls_cert_mocked():
    future_dt = datetime.now(timezone.utc) + timedelta(days=60)
    past_dt = datetime.now(timezone.utc) - timedelta(days=30)
    cert_dict = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Let's Encrypt"),), (("commonName", "R3"),)),
        "notBefore": past_dt.strftime("%b %d %H:%M:%S %Y GMT"),
        "notAfter": future_dt.strftime("%b %d %H:%M:%S %Y GMT"),
        "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
    }

    fake_ssock = MagicMock()
    fake_ssock.__enter__.return_value = fake_ssock
    fake_ssock.getpeercert.return_value = cert_dict
    fake_ssock.version.return_value = "TLSv1.3"
    fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_ssock

    with patch.object(nic_stack.ssl, "create_default_context", return_value=fake_ctx), \
         patch.object(nic_stack.socket, "create_connection", return_value=fake_sock):
        ok, info, err = nic_stack.inspect_tls_cert("https://example.com/path", 443)

    assert ok is True
    assert err == ""
    assert info["host"] == "example.com"
    assert info["protocol"] == "TLSv1.3"
    assert info["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert info["common_name"] == "example.com"
    assert info["issuer_org"] == "Let's Encrypt"
    assert 58 <= info["days_left"] <= 60
    assert "www.example.com" in info["san"]

    assert nic_stack.inspect_tls_cert("")[0] is False


# ---------------------------------------------------------------------------
# 9. Subnet / CIDR Calculator
# ---------------------------------------------------------------------------
def test_calculate_subnet_ipv4_and_ipv6():
    ok, d24, err = nic_stack.calculate_subnet("192.168.1.42/24")
    assert ok is True and err == ""
    assert d24["cidr"] == "192.168.1.0/24"
    assert d24["network"] == "192.168.1.0"
    assert d24["broadcast"] == "192.168.1.255"
    assert d24["netmask"] == "255.255.255.0"
    assert d24["wildcard"] == "0.0.0.255"
    assert d24["first_host"] == "192.168.1.1"
    assert d24["last_host"] == "192.168.1.254"
    assert d24["usable_hosts"] == 254
    assert d24["is_private"] is True
    assert d24["ip_class"] == "Class C"

    ok31, d31, _ = nic_stack.calculate_subnet("10.0.0.0/31")
    assert ok31 is True and d31["usable_hosts"] == 2

    ok32, d32, _ = nic_stack.calculate_subnet("8.8.8.8/32")
    assert ok32 is True and d32["usable_hosts"] == 1 and d32["is_private"] is False

    ok6, d6, _ = nic_stack.calculate_subnet("fd00:1234::/64")
    assert ok6 is True and d6["version"] == 6 and d6["ip_class"] == "IPv6"

    assert nic_stack.calculate_subnet("999.999.999.999/24")[0] is False
    assert nic_stack.calculate_subnet("")[0] is False


# ---------------------------------------------------------------------------
# 10. Offscreen NicStackModule UI Instantiation & Lifecycle
# ---------------------------------------------------------------------------
def test_nic_stack_module_offscreen_lifecycle(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication
    from modules.network_diagnostics.nic_stack_module import NicStackModule

    app = QApplication.instance() or QApplication([])
    assert app is not None

    mod = NicStackModule()
    assert mod.name == "NIC & Stack Pro"
    assert mod.requires_admin is False

    # on_start must only store app; refresh_data before create_widget must be safe
    fake_app = object()
    mod.on_start(fake_app)
    assert mod.app is fake_app
    mod.refresh_data()  # must not raise

    widget = mod.create_widget()
    assert widget is not None
    assert mod._tabs is not None
    assert mod._tabs.count() == 4
    tab_titles = [mod._tabs.tabText(i) for i in range(4)]
    assert tab_titles == [
        "NIC & TCP Stack",
        "Packet Capture (pktmon)",
        "Proxy, WSL2 & TLS",
        "Subnet Calculator",
    ]

    mod.on_deactivate()
    mod.on_stop()
    widget.deleteLater()
