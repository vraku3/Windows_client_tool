"""Unit tests for LAN Utilities engine (`lan_utilities.py`) and UI (`lan_utilities_module.py`)."""
from __future__ import annotations

import ast
import pathlib
import struct
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest

from modules.network_diagnostics import lan_utilities as lu
from modules.network_diagnostics.lan_utilities_module import LanUtilitiesModule

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src" / "modules" / "network_diagnostics"


# ---------------------------------------------------------------------------
# 1. LocalFileShareServer tests
# ---------------------------------------------------------------------------

def test_local_file_share_single_file_serve_and_stop(tmp_path):
    sample = tmp_path / "hello world.txt"
    sample.write_text("WinClientTool LAN share payload", encoding="utf-8")

    logged = []
    srv = lu.LocalFileShareServer(
        target_path=str(sample),
        bind_ip="127.0.0.1",
        port=0,
        on_access=lambda ts, ip, path, status: logged.append((ts, ip, path, status)),
    )
    try:
        url = srv.start()
        assert srv.is_running
        assert url.startswith("http://127.0.0.1:")
        assert "hello%20world.txt" in url

        with urllib.request.urlopen(url, timeout=3) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert body == "WinClientTool LAN share payload"

        # Unknown path should return 404 in single-file mode
        bad_url = f"http://127.0.0.1:{srv.port}/other.txt"
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad_url, timeout=3)
        assert exc_info.value.code == 404

        assert len(logged) >= 2
        statuses = [entry[3] for entry in logged]
        assert 200 in statuses
        assert 404 in statuses
        assert len(srv.get_access_log()) >= 2
    finally:
        srv.stop()

    assert not srv.is_running
    # Idempotent stop
    srv.stop()


def test_local_file_share_directory_mode(tmp_path):
    (tmp_path / "readme.txt").write_text("dir-file-content", encoding="utf-8")
    with lu.LocalFileShareServer(str(tmp_path), bind_ip="127.0.0.1", port=0) as srv:
        assert srv.url.endswith("/")
        with urllib.request.urlopen(srv.url + "readme.txt", timeout=3) as resp:
            assert resp.status == 200
            assert resp.read().decode("utf-8") == "dir-file-content"
    assert not srv.is_running


def test_get_primary_lan_ip_returns_ipv4_string():
    ip = lu.get_primary_lan_ip()
    assert isinstance(ip, str)
    parts = ip.split(".")
    assert len(parts) == 4


# ---------------------------------------------------------------------------
# 2. Wi-Fi parser & QR payload tests
# ---------------------------------------------------------------------------

def test_parse_wifi_profile_list_and_detail():
    list_output = """
Profiles on interface Wi-Fi:

Group policy profiles (read only)
---------------------------------
    <None>

User profiles
-------------
    All User Profile     : HomeFiber_5G
    All User Profile     : Cafe:Guest;Net
    Current User Profile : LabBench
"""
    names = lu.parse_wifi_profile_list(list_output)
    assert names == ["HomeFiber_5G", "Cafe:Guest;Net", "LabBench"]

    detail_output = """
Profile HomeFiber_5G on interface Wi-Fi:
=======================================================================

SSID name              : "HomeFiber_5G"
Security settings
-----------------
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Security key           : Present
    Key Content            : S3cr;et,P:ss\\word
"""
    detail = lu.parse_wifi_profile_detail(detail_output, fallback_ssid="HomeFiber_5G")
    assert detail["ssid"] == "HomeFiber_5G"
    assert detail["auth"] == "WPA2-Personal"
    assert detail["cipher"] == "CCMP"
    assert detail["security_key"] == "Present"
    assert detail["password"] == r"S3cr;et,P:ss\word"
    assert detail["qr_auth"] == "WPA"


def test_build_wifi_qr_payload_escaping_and_auth():
    payload = lu.build_wifi_qr_payload(
        ssid=r"My;Wi,Fi:Home\5G",
        password=r"p\a;s,s:123",
        auth="WPA2-Personal",
    )
    assert payload == r"WIFI:T:WPA;S:My\;Wi\,Fi\:Home\\5G;P:p\\a\;s\,s\:123;;"

    open_payload = lu.build_wifi_qr_payload("GuestNet", "ignored", auth="Open")
    assert open_payload == "WIFI:T:nopass;S:GuestNet;P:;;"

    wep_payload = lu.build_wifi_qr_payload("Legacy", "12345", auth="WEP")
    assert wep_payload == "WIFI:T:WEP;S:Legacy;P:12345;;"


def test_render_simple_qr_ascii_is_deterministic_and_safe():
    payload = lu.build_wifi_qr_payload("HomeNet", "Pass1234", "WPA")
    out1 = lu.render_simple_qr_ascii(payload)
    out2 = lu.render_simple_qr_ascii(payload)
    assert isinstance(out1, str) and len(out1) > 20
    assert out1 == out2


# ---------------------------------------------------------------------------
# 3. Network Snapshot & Diff tests
# ---------------------------------------------------------------------------

def test_diff_network_snapshots_detects_all_changes(tmp_path):
    before = {
        "timestamp": "2026-11-30T10:00:00",
        "hostname": "GAMING-PC",
        "primary_ip": "192.168.1.50",
        "adapters": {
            "Ethernet": {
                "is_up": True,
                "speed_mbps": 1000,
                "mtu": 1500,
                "ipv4": ["192.168.1.50"],
                "ipv6": ["fe80::1"],
                "mac": "AA-BB-CC-DD-EE-01",
            },
            "OldVPN": {
                "is_up": False,
                "speed_mbps": 0,
                "mtu": 1400,
                "ipv4": [],
                "ipv6": [],
                "mac": "00-11-22-33-44-55",
            },
        },
        "listening_ports_count": 5,
        "listening_ports": [80, 443],
        "proxy": {"enabled": False, "server": "", "override": "", "auto_config_url": ""},
        "hosts_sha256": "aaaa111122223333",
    }

    assert lu.diff_network_snapshots(before, before) == []

    after = {
        "timestamp": "2026-11-30T10:05:00",
        "hostname": "GAMING-PC",
        "primary_ip": "192.168.1.55",
        "adapters": {
            "Ethernet": {
                "is_up": True,
                "speed_mbps": 2500,
                "mtu": 1500,
                "ipv4": ["192.168.1.55"],
                "ipv6": ["fe80::1"],
                "mac": "AA-BB-CC-DD-EE-01",
            },
            "Wi-Fi": {
                "is_up": True,
                "speed_mbps": 866,
                "mtu": 1500,
                "ipv4": ["192.168.1.60"],
                "ipv6": [],
                "mac": "AA-BB-CC-DD-EE-02",
            },
        },
        "listening_ports_count": 6,
        "listening_ports": [80, 443, 8080],
        "proxy": {"enabled": True, "server": "127.0.0.1:8888", "override": "", "auto_config_url": ""},
        "hosts_sha256": "bbbb444455556666",
    }

    diffs = lu.diff_network_snapshots(before, after)
    joined = "\n".join(diffs)
    assert "Primary LAN IP changed" in joined
    assert "Adapter added: Wi-Fi" in joined
    assert "Adapter removed: OldVPN" in joined
    assert "1000 Mbps -> 2500 Mbps" in joined
    assert "IPv4 added: 192.168.1.55" in joined
    assert "IPv4 removed: 192.168.1.50" in joined
    assert "Listening TCP sockets count: 5 -> 6" in joined
    assert "8080" in joined
    assert "Proxy enabled" in joined
    assert "Proxy server" in joined
    assert "Hosts file SHA-256 changed" in joined

    # Save / Load round-trip
    snap_file = tmp_path / "snap.json"
    lu.save_snapshot(before, str(snap_file))
    loaded = lu.load_snapshot(str(snap_file))
    assert loaded == before


def test_capture_network_snapshot_shape():
    snap = lu.capture_network_snapshot()
    for key in ("timestamp", "hostname", "primary_ip", "adapters", "listening_ports_count", "proxy", "hosts_sha256"):
        assert key in snap
    assert isinstance(snap["adapters"], dict)
    assert isinstance(snap["listening_ports_count"], int)


# ---------------------------------------------------------------------------
# 4. UPnP SSDP response parser test
# ---------------------------------------------------------------------------

def test_parse_ssdp_response():
    raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"CACHE-CONTROL: max-age=1800\r\n"
        b"LOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n"
        b"SERVER: Linux/5.4 UPnP/1.1 MiniUPnPd/2.2\r\n"
        b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        b"USN: uuid:1234-5678::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        b"\r\n"
    )
    parsed = lu.parse_ssdp_response(raw, sender_ip="192.168.1.1")
    assert parsed is not None
    assert parsed["ip"] == "192.168.1.1"
    assert parsed["location"] == "http://192.168.1.1:5000/rootDesc.xml"
    assert "MiniUPnPd" in parsed["server"]
    assert "uuid:1234-5678" in parsed["usn"]

    assert lu.parse_ssdp_response(b"NOT_HTTP_DATA") is None


# ---------------------------------------------------------------------------
# 5. NTP packet parser test
# ---------------------------------------------------------------------------

def test_parse_ntp_response_computes_exact_offset_and_rtt():
    # Construct a synthetic 48-byte SNTP v4 server response (LI=0, VN=4, Mode=4 -> 0x24, Stratum=2)
    t1 = 1_700_000_000.000
    t4 = 1_700_000_000.040  # 40 ms elapsed locally
    # Server is +50 ms ahead of local clock, 10 ms processing time
    t2 = 1_700_000_000.065
    t3 = 1_700_000_000.075

    def to_ntp_parts(unix_ts: float):
        ntp_ts = unix_ts + lu._NTP_EPOCH_DELTA
        sec = int(ntp_ts)
        frac = int((ntp_ts - sec) * (1 << 32))
        return sec, frac

    rx_sec, rx_frac = to_ntp_parts(t2)
    tx_sec, tx_frac = to_ntp_parts(t3)

    pkt = bytearray(48)
    pkt[0] = 0x24  # LI=0, VN=4, Mode=4
    pkt[1] = 2     # Stratum 2
    struct.pack_into("!IIII", pkt, 32, rx_sec, rx_frac, tx_sec, tx_frac)

    offset_ms, delay_ms, stratum = lu.parse_ntp_response(bytes(pkt), t1, t4)
    assert stratum == 2
    assert offset_ms == pytest.approx(50.0, abs=0.05)
    assert delay_ms == pytest.approx(30.0, abs=0.05)

    # Error cases
    with pytest.raises(ValueError):
        lu.parse_ntp_response(b"\x24" * 10, t1, t4)
    bad_stratum = bytearray(pkt)
    bad_stratum[1] = 0
    with pytest.raises(ValueError):
        lu.parse_ntp_response(bytes(bad_stratum), t1, t4)
    bad_li = bytearray(pkt)
    bad_li[0] = 0xE4  # LI=3 unsynchronized
    with pytest.raises(ValueError):
        lu.parse_ntp_response(bytes(bad_li), t1, t4)


# ---------------------------------------------------------------------------
# 6. Markdown diagnostic summary test
# ---------------------------------------------------------------------------

def test_build_diagnostic_markdown_summary():
    snap = {
        "timestamp": "2026-11-30T12:00:00",
        "hostname": "DESK-RIG",
        "primary_ip": "192.168.1.42",
        "adapters": {
            "Ethernet": {"is_up": True, "speed_mbps": 1000, "ipv4": ["192.168.1.42"]},
            "Wi-Fi": {"is_up": False, "speed_mbps": 0, "ipv4": []},
        },
        "listening_ports_count": 14,
        "proxy": {"enabled": False, "server": "", "override": "", "auto_config_url": ""},
        "hosts_sha256": "abcdef1234567890",
    }
    md = lu.build_diagnostic_markdown_summary(snap, ntp_note="offset +2.10 ms")
    lines = [ln for ln in md.splitlines() if ln.strip()]
    assert 8 <= len(lines) <= 12
    assert "DESK-RIG" in md
    assert "192.168.1.42" in md
    assert "abcdef123456" in md
    assert "offset +2.10 ms" in md


# ---------------------------------------------------------------------------
# 7. Offscreen UI module lifecycle & static safety guards
# ---------------------------------------------------------------------------

def test_lan_utilities_module_lifecycle_and_stop_safety(tmp_path):
    mod = LanUtilitiesModule()
    fake_app = SimpleNamespace(config=None)
    mod.on_start(fake_app)
    assert mod.app is fake_app

    # refresh_data() and on_stop() must be safe BEFORE create_widget()
    mod.refresh_data()
    mod.on_stop()

    widget = mod.create_widget()
    assert widget is not None
    assert mod._tabs is not None
    tab_titles = [mod._tabs.tabText(i) for i in range(mod._tabs.count())]
    assert tab_titles == [
        "Quick LAN File Share",
        "Wi-Fi Keys & QR",
        "Snapshot & Diff",
        "UPnP, NTP & Summary",
    ]

    # Start an actual localhost share via the tab, then verify on_deactivate() stops it
    sample = tmp_path / "test.txt"
    sample.write_text("ok", encoding="utf-8")
    mod._share_tab._path_edit.setText(str(sample))
    mod._share_tab._bind_combo.setCurrentIndex(1)  # 127.0.0.1
    mod._share_tab._start_share()
    assert mod._share_tab._server is not None
    assert mod._share_tab._server.is_running

    mod.on_deactivate()
    assert mod._share_tab._server is None

    mod.refresh_data()
    mod.on_stop()


def test_engine_has_zero_pyqt6_and_pythoncom_imports():
    tree = ast.parse((SRC_DIR / "lan_utilities.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("PyQt6"), f"Forbidden PyQt6 import: {alias.name}"
                assert alias.name != "pythoncom", "Forbidden pythoncom import"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("PyQt6"), f"Forbidden PyQt6 import: {mod}"
            assert mod != "pythoncom", "Forbidden pythoncom import"


def test_ui_module_has_zero_inline_stylesheets():
    tree = ast.parse((SRC_DIR / "lan_utilities_module.py").read_text(encoding="utf-8"))
    offenders = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "setStyleSheet"
    ]
    assert offenders == [], f"Found inline setStyleSheet() calls at lines: {offenders}"
