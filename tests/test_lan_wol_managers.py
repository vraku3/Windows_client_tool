"""Unit and UI smoke tests for LAN Discovery Pro and Wake-on-LAN Pro."""
from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from modules.remote_tools import lan_discovery as ld
from modules.remote_tools import wol_manager as wm


# ---------------------------------------------------------------------------
# lan_discovery tests
# ---------------------------------------------------------------------------


def test_detect_local_subnets_filters_loopback_and_link_local():
    fake_addrs = {
        "Loopback": [SimpleNamespace(family=socket.AF_INET, address="127.0.0.1", netmask="255.0.0.0")],
        "APIPA": [SimpleNamespace(family=socket.AF_INET, address="169.254.12.34", netmask="255.255.0.0")],
        "Ethernet": [
            SimpleNamespace(family=socket.AF_INET6, address="fe80::1", netmask=None),
            SimpleNamespace(family=socket.AF_INET, address="192.168.1.42", netmask="255.255.255.0"),
        ],
        "Wi-Fi": [SimpleNamespace(family=socket.AF_INET, address="10.0.5.19", netmask="255.255.255.0")],
    }
    with patch.object(ld.psutil, "net_if_addrs", return_value=fake_addrs):
        subnets = ld.detect_local_subnets()

    assert len(subnets) == 2
    by_iface = {s.interface: s for s in subnets}
    assert by_iface["Ethernet"] == ld.SubnetInfo("Ethernet", "192.168.1.42", "192.168.1", "255.255.255.0")
    assert by_iface["Wi-Fi"] == ld.SubnetInfo("Wi-Fi", "10.0.5.19", "10.0.5", "255.255.255.0")


def test_parse_arp_output_normalizes_macs_and_skips_broadcast():
    sample = """
Interface: 192.168.1.42 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.1           04-d4-c4-11-22-33     dynamic
  192.168.1.50          00-11-32-aa-bb-cc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
    table = ld.parse_arp_output(sample)
    assert table == {
        "192.168.1.1": "04:D4:C4:11:22:33",
        "192.168.1.50": "00:11:32:AA:BB:CC",
    }


def test_lookup_oui_vendor_curated_table():
    assert len(ld.OUI_VENDORS) >= 60
    assert ld.lookup_oui_vendor("04:D4:C4:11:22:33") == "ASUS"
    assert ld.lookup_oui_vendor("00-11-32-aa-bb-cc") == "Synology"
    assert ld.lookup_oui_vendor("b827.eb12.3456") == "Raspberry Pi"
    assert ld.lookup_oui_vendor("00:15:5D:01:02:03") == "Hyper-V"
    assert ld.lookup_oui_vendor("00:00:00:00:00:00") == ""
    assert ld.lookup_oui_vendor("not-a-mac") == ""


@pytest.mark.parametrize(
    "output,rc,alive,rtt,ttl,os_hint",
    [
        (
            "Reply from 192.168.1.10: bytes=32 time<1ms TTL=128",
            0,
            True,
            0.5,
            128,
            "Windows",
        ),
        (
            "Reply from 192.168.1.20: bytes=32 time=14ms TTL=64",
            0,
            True,
            14.0,
            64,
            "Linux / NAS / macOS",
        ),
        (
            "Reply from 192.168.1.1: bytes=32 time=2ms TTL=255",
            0,
            True,
            2.0,
            255,
            "Network / Router",
        ),
        (
            "Reply from 192.168.1.42: Destination host unreachable.",
            0,
            False,
            None,
            None,
            "",
        ),
        (
            "Request timed out.",
            1,
            False,
            None,
            None,
            "",
        ),
    ],
)
def test_parse_ping_output(output, rc, alive, rtt, ttl, os_hint):
    res = ld.parse_ping_output("192.168.1.10", output, rc)
    assert res.alive is alive
    assert res.rtt_ms == rtt
    assert res.ttl == ttl
    assert res.os_hint == os_hint


def test_diff_lan_scans_marks_new_online_hosts():
    results = [
        ld.PingResult(ip="192.168.1.1", alive=True),
        ld.PingResult(ip="192.168.1.2", alive=True),
        ld.PingResult(ip="192.168.1.3", alive=False),
    ]
    new_ips = ld.diff_lan_scans({"192.168.1.1"}, results)
    assert new_ips == {"192.168.1.2"}
    assert results[0].is_new is False
    assert results[1].is_new is True
    assert results[2].is_new is False


def test_export_lan_csv_and_json():
    results = [
        ld.PingResult(
            ip="192.168.1.10",
            alive=True,
            rtt_ms=1.5,
            ttl=128,
            os_hint="Windows",
            hostname="gaming-pc",
            mac="04:D4:C4:11:22:33",
            vendor="ASUS",
            open_ports=[3389, 445],
            is_new=True,
        )
    ]
    csv_text = ld.export_lan_csv(results)
    assert "IP Address,Status,Hostname,MAC Address,Vendor" in csv_text
    assert "192.168.1.10,Online,gaming-pc,04:D4:C4:11:22:33,ASUS,1.5,128,Windows,\"3389,445\",Yes" in csv_text

    parsed = json.loads(ld.export_lan_json(results))
    assert len(parsed) == 1
    assert parsed[0]["ip"] == "192.168.1.10"
    assert parsed[0]["open_ports"] == [3389, 445]


def test_probe_remote_ports_collects_open_ports():
    fake_sock = MagicMock()
    fake_sock.connect_ex.side_effect = lambda addr: 0 if addr[1] in (3389, 445) else 10061
    with patch.object(ld.socket, "socket", return_value=fake_sock):
        open_ports = ld.probe_remote_ports("192.168.1.10", ports=(3389, 22, 445), timeout=0.1)
    assert open_ports == [3389, 445]


# ---------------------------------------------------------------------------
# wol_manager tests
# ---------------------------------------------------------------------------


def test_load_and_save_wol_devices_roundtrip(tmp_path):
    store = tmp_path / "wol_devices.json"
    assert wm.load_wol_devices(store) == []

    devices = [
        wm.WolDevice(name="NAS", mac="00:11:32:AA:BB:CC", ip="192.168.1.50", port=9, auto_connect="ssh"),
        wm.WolDevice(name="Gaming PC", mac="04:D4:C4:11:22:33", ip="192.168.1.10", port=7, auto_connect="rdp"),
    ]
    wm.save_wol_devices(devices, store)
    loaded = wm.load_wol_devices(store)
    assert loaded == devices


def test_send_magic_packet_payload_and_source_bind():
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    with patch.object(wm.socket, "socket", return_value=fake_sock):
        wm.send_magic_packet("04-d4-c4-11-22-33", broadcast="192.168.1.255", port=9, source_ip="192.168.1.42")

    fake_sock.bind.assert_called_once_with(("192.168.1.42", 0))
    args, _kwargs = fake_sock.sendto.call_args
    payload, dest = args
    assert len(payload) == 102
    assert payload[:6] == b"\xff" * 6
    assert payload[6:] == bytes.fromhex("04d4c4112233") * 16
    assert dest == ("192.168.1.255", 9)

    with pytest.raises(ValueError):
        wm.send_magic_packet("ZZ:ZZ:ZZ")


def test_check_local_wol_readiness_detects_fast_startup_and_nic_props():
    nic_json = json.dumps([
        {"Name": "Ethernet", "DisplayName": "Wake on Magic Packet", "DisplayValue": "Enabled"},
    ])
    fake_proc = SimpleNamespace(returncode=0, stdout=nic_json, stderr="")

    with patch.object(wm, "_read_fast_startup_registry", return_value=True), \
         patch.object(wm.subprocess, "run", return_value=fake_proc):
        report = wm.check_local_wol_readiness()

    assert report.fast_startup_enabled is True
    assert report.ready is False
    assert any("Fast Startup" in w for w in report.warnings)
    assert len(report.nic_wol_settings) == 1

    with patch.object(wm, "_read_fast_startup_registry", return_value=False), \
         patch.object(wm.subprocess, "run", return_value=fake_proc):
        report_ok = wm.check_local_wol_readiness()

    assert report_ok.fast_startup_enabled is False
    assert report_ok.ready is True


def test_remote_power_action_commands_and_validation():
    ok, msg = wm.remote_power_action("bad host; calc", action="restart", method="rpc")
    assert ok is False

    ok_sleep, _msg_sleep = wm.remote_power_action("192.168.1.10", action="sleep", method="rpc")
    assert ok_sleep is False

    fake_proc = SimpleNamespace(returncode=0, stdout="ok", stderr="")
    with patch.object(wm.subprocess, "run", return_value=fake_proc) as mock_run:
        ok_rpc, _ = wm.remote_power_action("192.168.1.10", action="restart", method="rpc")
        assert ok_rpc is True
        assert mock_run.call_args[0][0][:4] == ["shutdown.exe", "/r", "/t", "5"]

        ok_ssh, _ = wm.remote_power_action("192.168.1.10", action="sleep", method="ssh", user="admin")
        assert ok_ssh is True
        cmd = mock_run.call_args[0][0]
        assert cmd[0] == "ssh"
        assert "admin@192.168.1.10" in cmd


# ---------------------------------------------------------------------------
# UI smoke tests & QSS rule compliance
# ---------------------------------------------------------------------------


def test_no_inline_set_stylesheet_in_new_tabs():
    base = SRC_DIR / "modules" / "remote_tools"
    for fname in ("lan_discovery_tab.py", "wol_pro_tab.py"):
        text = (base / fname).read_text(encoding="utf-8")
        assert "setStyleSheet(" not in text, f"Inline setStyleSheet found in {fname}"


def test_lan_discovery_tab_ui_smoke(qapp):
    from modules.remote_tools.lan_discovery_tab import LanDiscoveryTab

    with patch.object(ld, "detect_local_subnets", return_value=[
        ld.SubnetInfo("Ethernet", "192.168.1.42", "192.168.1", "255.255.255.0")
    ]):
        tab = LanDiscoveryTab()

    try:
        r1 = ld.PingResult(ip="192.168.1.1", alive=True, rtt_ms=1.2, ttl=64, os_hint="Linux / NAS / macOS", is_new=False)
        r2 = ld.PingResult(ip="192.168.1.20", alive=True, rtt_ms=0.5, ttl=128, os_hint="Windows", is_new=True)
        r3 = ld.PingResult(ip="192.168.1.99", alive=False)

        tab._on_host_result(r1)
        tab._on_host_result(r2)
        tab._on_host_result(r3)

        assert tab._table.rowCount() == 3
        row_for = {tab._table.item(r, 0).text(): r for r in range(tab._table.rowCount())}
        # Online-only is checked by default
        assert not tab._table.isRowHidden(row_for["192.168.1.1"])
        assert not tab._table.isRowHidden(row_for["192.168.1.20"])
        assert tab._table.isRowHidden(row_for["192.168.1.99"])

        # Toggle New-only filter chip
        tab._new_chip.setChecked(True)
        assert tab._table.isRowHidden(row_for["192.168.1.1"])
        assert not tab._table.isRowHidden(row_for["192.168.1.20"])
        assert tab._table.isRowHidden(row_for["192.168.1.99"])
    finally:
        tab.cancel_all()
        tab.close()
        tab.deleteLater()
        qapp.processEvents()


def test_wol_pro_tab_ui_smoke(qapp, tmp_path):
    from modules.remote_tools.wol_pro_tab import WolProTab

    store = tmp_path / "wol_devices.json"
    fake_report = wm.WolReadinessReport(fast_startup_enabled=False, nic_wol_settings=[], warnings=[], ready=True)

    with patch.object(wm, "default_wol_devices_path", return_value=store), \
         patch.object(wm, "check_local_wol_readiness", return_value=fake_report), \
         patch.object(ld, "detect_local_subnets", return_value=[]):
        tab = WolProTab()
        try:
            tab.add_device_from_lan("Gaming PC", "04:D4:C4:11:22:33", "192.168.1.10")
            assert tab._table.rowCount() == 1
            assert tab._table.item(0, 0).text() == "Gaming PC"
            assert tab._table.item(0, 1).text() == "04:D4:C4:11:22:33"
        finally:
            tab.cancel_all()
            tab.close()
            tab.deleteLater()
            qapp.processEvents()
