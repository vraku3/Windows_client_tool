"""Unit tests for Wi-Fi Pro Tools (wifi_pro_tools.py) and Route Simulator (route_pro.py)."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from modules.wifi_analyzer.wifi_pro_tools import (
    BAND_24,
    BAND_5,
    BAND_6,
    ChannelScore,
    audit_wifi_security,
    score_wifi_channels,
    set_wifi_background_scan,
)
from modules.network_diagnostics.route_pro import (
    RouteEntry,
    add_static_route,
    delete_static_route,
    get_global_network_summary,
    parse_link_speed_mbps,
    parse_route_print_ipv4,
    simulate_route_decision,
)


# ── Codebase safety guardrails ──────────────────────────────────────────────

@pytest.mark.parametrize(
    "rel_path",
    [
        "src/modules/wifi_analyzer/wifi_pro_tools.py",
        "src/modules/network_diagnostics/route_pro.py",
    ],
)
def test_engine_files_are_qt_free_and_sac_safe(rel_path: str) -> None:
    text = (ROOT / rel_path).read_text(encoding="utf-8")
    assert "PyQt6" not in text
    assert "pythoncom" not in text
    assert "Add-Type" not in text


# ── Wi-Fi Channel Optimizer ─────────────────────────────────────────────────

def test_score_wifi_channels_empty_networks() -> None:
    result = score_wifi_channels([])
    assert set(result.keys()) == {BAND_24, BAND_5, BAND_6}
    for band, scores in result.items():
        assert len(scores) > 0
        assert all(isinstance(s, ChannelScore) for s in scores)
        assert sum(1 for s in scores if s.recommended) == 1
        assert all(s.congestion_score == 0.0 and s.ap_count == 0 for s in scores)


def test_score_24ghz_adjacent_channel_overlap_and_signal_formats() -> None:
    networks = [
        # Strong AP on ch 2 overlaps BOTH ch 1 (dist 1, w=0.8) and ch 6 (dist 4, w=0.2)
        {"band": "2.4 GHz", "channel": 2, "signal_pct": 100},
        # Moderate AP on ch 6 via netsh Title Case keys
        {"Band": "2.4 GHz", "Channel": "6", "Signal %": 80},
        # Weak AP on ch 11 via dBm RSSI (-90 dBm -> 20%)
        {"band": "2.4 GHz", "channel": 11, "rssi": -90},
    ]
    scores = {s.channel: s for s in score_wifi_channels(networks)[BAND_24]}
    assert set(scores.keys()) == {1, 6, 11}

    # Ch 1 gets 100 * 0.8 = 80.0
    assert scores[1].congestion_score == pytest.approx(80.0)
    assert scores[1].ap_count == 1
    # Ch 6 gets 100 * 0.2 + 80 * 1.0 = 100.0
    assert scores[6].congestion_score == pytest.approx(100.0)
    assert scores[6].ap_count == 2
    # Ch 11 gets 20 * 1.0 = 20.0 (no overlap from ch 2 or ch 6)
    assert scores[11].congestion_score == pytest.approx(20.0)
    assert scores[11].ap_count == 1

    assert scores[11].recommended is True
    assert scores[1].recommended is False
    assert scores[6].recommended is False


def test_score_5ghz_dfs_avoidance() -> None:
    # Congest every non-DFS 5 GHz channel (UNII-1 and UNII-3) while leaving DFS clean
    non_dfs = (36, 40, 44, 48, 149, 153, 157, 161, 165)
    networks = [
        {"band": "5 GHz", "channel": ch, "signal_pct": 90 if ch != 149 else 30}
        for ch in non_dfs
    ]

    # avoid_dfs=True must recommend the least-congested non-DFS channel (149)
    res_avoid = score_wifi_channels(networks, avoid_dfs=True)[BAND_5]
    rec_avoid = [s for s in res_avoid if s.recommended]
    assert len(rec_avoid) == 1
    assert rec_avoid[0].channel == 149
    assert rec_avoid[0].is_dfs is False

    # Verify DFS flagging on 52..144
    dfs_channels = {s.channel for s in res_avoid if s.is_dfs}
    assert 52 in dfs_channels and 100 in dfs_channels and 144 in dfs_channels
    assert 36 not in dfs_channels and 149 not in dfs_channels

    # avoid_dfs=False can recommend an empty DFS channel (ch 52)
    res_allow = score_wifi_channels(networks, avoid_dfs=False)[BAND_5]
    rec_allow = [s for s in res_allow if s.recommended]
    assert len(rec_allow) == 1
    assert rec_allow[0].is_dfs is True
    assert rec_allow[0].congestion_score == 0.0


def test_score_6ghz_psc_and_observed_channels() -> None:
    networks = [
        {"band": "6 GHz", "channel": 5, "signal_pct": 95},
        {"band": "6 GHz", "channel": 37, "signal_pct": 70},
        {"band": "6 GHz", "channel": 13, "signal_pct": 60},  # non-PSC observed channel
    ]
    scores = {s.channel: s for s in score_wifi_channels(networks)[BAND_6]}
    assert 13 in scores
    assert scores[5].congestion_score == 95.0
    assert scores[37].congestion_score == 70.0
    assert scores[21].congestion_score == 0.0
    assert scores[21].recommended is True
    assert all(not s.is_dfs for s in scores.values())


# ── Wi-Fi Security Audit ────────────────────────────────────────────────────

def test_audit_wifi_security_detects_weak_and_ignores_strong() -> None:
    networks = [
        {"SSID": "CoffeeFree", "BSSID": "aa:bb:cc:00:00:01", "Authentication": "Open", "Security": "None"},
        {"SSID": "OldRouter", "BSSID": "aa:bb:cc:00:00:02", "Authentication": "WEP", "Security": "WEP"},
        {"SSID": "LegacyAP", "BSSID": "aa:bb:cc:00:00:03", "Authentication": "WPA2-Personal", "Security": "TKIP"},
        {"SSID": "AncientWPA", "BSSID": "aa:bb:cc:00:00:04", "Authentication": "WPA-Personal", "Security": "CCMP"},
        {"SSID": "SafeHome2", "BSSID": "aa:bb:cc:00:00:05", "Authentication": "WPA2-Personal", "Security": "CCMP"},
        {"SSID": "SafeHome3", "BSSID": "aa:bb:cc:00:00:06", "Authentication": "WPA3-Personal", "Security": "GCMP"},
        {"SSID": "PublicOWE", "BSSID": "aa:bb:cc:00:00:07", "Authentication": "OWE", "Security": "CCMP"},
    ]
    findings = audit_wifi_security(networks)
    weak = [f for f in findings if f["issue_type"] == "weak_security"]
    assert len(weak) == 4
    by_ssid = {f["ssid"]: f["security"] for f in weak}
    assert by_ssid == {
        "CoffeeFree": "Open",
        "OldRouter": "WEP",
        "LegacyAP": "WPA-TKIP",
        "AncientWPA": "WPA-TKIP",
    }
    assert "SafeHome2" not in by_ssid
    assert "SafeHome3" not in by_ssid
    assert "PublicOWE" not in by_ssid


def test_audit_wifi_security_detects_evil_twin_and_ignores_mesh_and_hidden() -> None:
    networks = [
        # Evil Twin: same SSID, one WPA2-Personal/CCMP and one Open/None
        {"ssid": "HomeWiFi", "bssid": "11:22:33:44:55:01", "authentication": "WPA2-Personal", "encryption": "CCMP"},
        {"ssid": "HomeWiFi", "bssid": "11:22:33:44:55:99", "authentication": "Open", "encryption": "None"},
        # Legitimate mesh: same SSID, identical security across BSSIDs
        {"ssid": "MeshNet", "bssid": "22:33:44:55:66:01", "authentication": "WPA3-Personal", "encryption": "GCMP"},
        {"ssid": "MeshNet", "bssid": "22:33:44:55:66:02", "authentication": "WPA3-Personal", "encryption": "GCMP"},
        # Hidden networks with different security should NOT trigger Evil Twin
        {"ssid": "", "bssid": "33:44:55:66:77:01", "authentication": "WPA2-Personal", "encryption": "CCMP"},
        {"ssid": "(hidden network)", "bssid": "33:44:55:66:77:02", "authentication": "WPA3-Personal", "encryption": "GCMP"},
    ]
    findings = audit_wifi_security(networks)
    twins = [f for f in findings if f["issue_type"] == "evil_twin"]
    assert len(twins) == 1
    assert twins[0]["ssid"] == "HomeWiFi"
    assert len(twins[0]["bssids"]) == 2
    assert twins[0]["severity"] == "critical"


# ── Gaming Anti-Stutter Toggle ──────────────────────────────────────────────

def test_set_wifi_background_scan_success_and_refusals() -> None:
    ok_proc = MagicMock(returncode=0, stdout="Auto configuration logic is disabled on interface \"Wi-Fi\".\n", stderr="")
    with patch("modules.wifi_analyzer.wifi_pro_tools.subprocess.run", return_value=ok_proc) as mock_run:
        ok, msg = set_wifi_background_scan("Wi-Fi", enable=False)
        assert ok is True
        assert "disabled" in msg.lower()
        cmd = mock_run.call_args[0][0]
        assert cmd == ["netsh", "wlan", "set", "autoconfig", "enabled=no", "interface=Wi-Fi"]

    # netsh exits 0 on refusal ("no such wireless interface")
    refused_proc = MagicMock(
        returncode=0,
        stdout="There is no such wireless interface on the system.\n",
        stderr="",
    )
    with patch("modules.wifi_analyzer.wifi_pro_tools.subprocess.run", return_value=refused_proc):
        ok, msg = set_wifi_background_scan("GhostAdapter", enable=True)
        assert ok is False
        assert "no such wireless interface" in msg.lower()

    # Empty / bad interface name fails fast without running subprocess
    with patch("modules.wifi_analyzer.wifi_pro_tools.subprocess.run") as mock_run:
        ok, _ = set_wifi_background_scan("   ", enable=False)
        assert ok is False
        ok2, _ = set_wifi_background_scan('Wi-Fi"bad', enable=True)
        assert ok2 is False
        mock_run.assert_not_called()


# ── Route Print Parser & Simulator ──────────────────────────────────────────

SAMPLE_ROUTE_PRINT = """\
===========================================================================
Interface List
 10...9c 6b 00 95 79 e7 ......Realtek PCIe 5GbE Family Controller
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.3.1     192.168.3.84     20
          0.0.0.0          0.0.0.0        10.8.0.1        10.8.0.2       35
        10.8.0.0      255.255.255.0         On-link         10.8.0.2     291
      192.168.3.0    255.255.255.0         On-link      192.168.3.84    276
     192.168.3.84  255.255.255.255         On-link      192.168.3.84    276
        10.20.0.0      255.255.0.0      192.168.3.254   192.168.3.84     15
     10.20.30.0      255.255.255.0        10.8.0.1        10.8.0.2       50
     10.20.30.5    255.255.255.255      192.168.3.99    192.168.3.84    100
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0          0.0.0.0      192.168.3.1  Default
===========================================================================
"""


def test_parse_route_print_ipv4() -> None:
    routes = parse_route_print_ipv4(SAMPLE_ROUTE_PRINT)
    assert len(routes) == 8
    assert all(isinstance(r, RouteEntry) for r in routes)

    # First default route
    r0 = routes[0]
    assert r0 == RouteEntry("0.0.0.0", "0.0.0.0", "192.168.3.1", "192.168.3.84", 20, 0)
    # On-link /24 route
    lan = [r for r in routes if r.destination == "192.168.3.0"][0]
    assert lan.gateway == "On-link"
    assert lan.prefix_len == 24
    assert lan.metric == 276
    # Persistent Routes section must NOT be parsed as Active Routes
    assert len([r for r in routes if r.destination == "0.0.0.0"]) == 2


def test_simulate_route_decision_lpm_and_metric_tiebreak() -> None:
    routes = parse_route_print_ipv4(SAMPLE_ROUTE_PRINT)

    # /32 host route wins over /24, /16, and /0 despite higher metric (100 vs 50 vs 15 vs 20)
    w_host = simulate_route_decision("10.20.30.5", routes)
    assert w_host is not None
    assert w_host.prefix_len == 32
    assert w_host.gateway == "192.168.3.99"

    # /24 wins over /16 despite higher metric (50 vs 15)
    w_24 = simulate_route_decision("10.20.30.42", routes)
    assert w_24 is not None
    assert w_24.prefix_len == 24
    assert w_24.gateway == "10.8.0.1"

    # /16 wins over /0
    w_16 = simulate_route_decision("10.20.99.1", routes)
    assert w_16 is not None
    assert w_16.prefix_len == 16
    assert w_16.gateway == "192.168.3.254"

    # Default /0 tiebreaker: metric 20 beats metric 35
    w_def = simulate_route_decision("1.1.1.1", routes)
    assert w_def is not None
    assert w_def.prefix_len == 0
    assert w_def.metric == 20
    assert w_def.gateway == "192.168.3.1"

    # Invalid IP or empty routes -> None
    assert simulate_route_decision("not-an-ip", routes) is None
    assert simulate_route_decision("8.8.8.8", []) is None


# ── Static Route Add / Delete ───────────────────────────────────────────────

def test_add_and_delete_static_route_commands_and_validation() -> None:
    ok_proc = MagicMock(returncode=0, stdout=" OK!\n", stderr="")
    with patch("modules.network_diagnostics.route_pro.subprocess.run", return_value=ok_proc) as mock_run:
        ok, msg = add_static_route("10.50.0.0", "255.255.0.0", "192.168.1.1", metric=15, persistent=True)
        assert ok is True
        assert mock_run.call_args[0][0] == [
            "route", "-p", "ADD", "10.50.0.0", "MASK", "255.255.0.0", "192.168.1.1", "METRIC", "15"
        ]

        ok2, _ = add_static_route("10.50.0.0", "255.255.0.0", "192.168.1.1", metric=10, persistent=False)
        assert ok2 is True
        assert mock_run.call_args[0][0] == [
            "route", "ADD", "10.50.0.0", "MASK", "255.255.0.0", "192.168.1.1", "METRIC", "10"
        ]

        ok3, _ = delete_static_route("10.50.0.0", "255.255.0.0")
        assert ok3 is True
        assert mock_run.call_args[0][0] == ["route", "DELETE", "10.50.0.0", "MASK", "255.255.0.0"]

        ok4, _ = delete_static_route("10.50.0.0")
        assert ok4 is True
        assert mock_run.call_args[0][0] == ["route", "DELETE", "10.50.0.0"]

    # Validation rejects bad inputs before invoking subprocess
    with patch("modules.network_diagnostics.route_pro.subprocess.run") as mock_run:
        assert add_static_route("bad", "255.255.255.0", "192.168.1.1")[0] is False
        assert add_static_route("10.0.0.0", "255.0.255.0", "192.168.1.1")[0] is False
        assert add_static_route("10.0.0.0", "255.255.255.0", "bad")[0] is False
        assert add_static_route("10.0.0.0", "255.255.255.0", "192.168.1.1", metric=0)[0] is False
        assert delete_static_route("not-an-ip")[0] is False
        mock_run.assert_not_called()

    # Elevation error from route.exe
    err_proc = MagicMock(
        returncode=1,
        stdout="The requested operation requires elevation.\n",
        stderr="",
    )
    with patch("modules.network_diagnostics.route_pro.subprocess.run", return_value=err_proc):
        ok, msg = add_static_route("10.50.0.0", "255.255.0.0", "192.168.1.1")
        assert ok is False
        assert "elevation" in msg.lower()


# ── Global Network Summary ──────────────────────────────────────────────────

def test_parse_link_speed_mbps() -> None:
    assert parse_link_speed_mbps("1 Gbps") == 1000.0
    assert parse_link_speed_mbps("2.5 Gbps") == 2500.0
    assert parse_link_speed_mbps("866.7 Mbps") == 866.7
    assert parse_link_speed_mbps("100 Kbps") == 0.1
    assert parse_link_speed_mbps(1_000_000_000) == 1000.0
    assert parse_link_speed_mbps("") is None
    assert parse_link_speed_mbps(None) is None


def test_get_global_network_summary() -> None:
    payload = {
        "adapter_name": "Ethernet",
        "link_speed": "2.5 Gbps",
        "lan_ipv4": "192.168.3.84",
        "default_gateway": "192.168.3.1",
        "dns_servers": ["1.1.1.1", "8.8.8.8"],
    }
    proc = MagicMock(returncode=0, stdout=json.dumps(payload), stderr="")
    with (
        patch("modules.network_diagnostics.route_pro.subprocess.run", return_value=proc),
        patch("modules.network_diagnostics.route_pro._read_proxy_enabled", return_value=True),
    ):
        summary = get_global_network_summary()
        assert summary == {
            "adapter_name": "Ethernet",
            "link_speed_mbps": 2500.0,
            "lan_ipv4": "192.168.3.84",
            "default_gateway": "192.168.3.1",
            "dns_servers": ["1.1.1.1", "8.8.8.8"],
            "proxy_enabled": True,
        }

    # Graceful fallback when PowerShell fails
    with (
        patch(
            "modules.network_diagnostics.route_pro.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="powershell", timeout=10),
        ),
        patch("modules.network_diagnostics.route_pro._read_proxy_enabled", return_value=False),
    ):
        fallback = get_global_network_summary()
        assert fallback["adapter_name"] == ""
        assert fallback["link_speed_mbps"] is None
        assert fallback["dns_servers"] == []
        assert fallback["proxy_enabled"] is False


# ── WifiAnalyzerModule Pro Optimizer & Audit UI Integration ─────────────────

def test_wifi_module_pro_optimizer_audit_and_bg_scan(qapp, monkeypatch) -> None:
    from modules.wifi_analyzer.wifi_module import WifiAnalyzerModule
    from modules.wifi_analyzer.wifi_scan import ScanResult
    from PyQt6.QtCore import QThreadPool

    module = WifiAnalyzerModule()
    module.create_widget()

    # Congest all non-DFS 5 GHz channels except 149 (light), plus Evil Twin & Open AP
    non_dfs_5 = (36, 40, 44, 48, 149, 153, 157, 161, 165)
    networks = [
        {"SSID": f"Five{ch}", "BSSID": f"aa:00:00:00:00:{ch:02x}",
         "Band": "5 GHz", "Channel": ch, "Signal %": 90 if ch != 149 else 25,
         "Authentication": "WPA2-Personal", "Security": "CCMP"}
        for ch in non_dfs_5
    ] + [
        {"SSID": "HomeWiFi", "BSSID": "11:22:33:44:55:01",
         "Band": "2.4 GHz", "Channel": 1, "Signal %": 95,
         "Authentication": "WPA2-Personal", "Security": "CCMP"},
        {"SSID": "HomeWiFi", "BSSID": "11:22:33:44:55:99",
         "Band": "2.4 GHz", "Channel": 6, "Signal %": 85,
         "Authentication": "Open", "Security": "None"},
    ]
    ifaces = [{"Name": "Wi-Fi 2", "State": "connected", "SSID": "HomeWiFi"}]
    scan = ScanResult(networks, ifaces, None, None)

    module._last_scan_networks = list(scan.networks)
    module._show_pro_tools(scan)

    # 1. Recommended Optimal Channels reflect avoid_dfs=True (Ch 149 on 5 GHz)
    assert "2.4 GHz: Ch 11" in module._pro_rec_lbl.text()
    assert "5 GHz: Ch 149" in module._pro_rec_lbl.text()
    assert "6 GHz: Ch 5" in module._pro_rec_lbl.text()
    assert module._pro_channel_table.rowCount() > 0

    # Unchecking Avoid DFS switches 5 GHz recommendation to an empty DFS channel
    module._pro_avoid_dfs_cb.setChecked(False)
    assert "(DFS)" in module._pro_rec_lbl.text()

    # 2. Security & Evil Twin audit highlights both Open and Evil Twin findings
    assert module._pro_audit_table.rowCount() == 2
    issues = {module._pro_audit_table.item(r, 1).text()
              for r in range(module._pro_audit_table.rowCount())}
    assert issues == {"Evil Twin", "Weak Security"}
    assert "Evil Twin" in module._pro_audit_summary_lbl.text()

    # 3. Interface combo picked up connected interface name
    assert module._pro_iface_combo.currentText() == "Wi-Fi 2"

    # 4. Gaming Anti-Stutter runs on Worker via QThreadPool.globalInstance().start
    from types import SimpleNamespace
    started = []
    monkeypatch.setattr(QThreadPool, "globalInstance", staticmethod(lambda: SimpleNamespace(start=started.append)))
    module._set_background_scan(False)
    assert len(started) == 1
    w = started[0]
    assert w in module._workers
    assert not module._pro_disable_bg_btn.isEnabled()

    w.signals.result.emit((True, "Background scanning disabled on 'Wi-Fi 2'."))
    w.signals.finished.emit()
    assert module._pro_disable_bg_btn.isEnabled()
    assert "disabled" in module._pro_bg_status_lbl.text().lower()
    assert w not in module._workers

    # Cancellation via on_stop()
    module._set_background_scan(True)
    w2 = started[-1]
    module.on_stop()
    assert w2.is_cancelled is True
    assert module._pro_enable_bg_btn.isEnabled()
